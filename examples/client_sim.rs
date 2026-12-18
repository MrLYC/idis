//! Dual-mode end-to-end client simulator for `idis` (`web`, `ipad` Wi-Fi/USB PeerTalk, `matrix`, `soak`).
//!
//! Features:
//! - **HTTPS / WSS (TLS Dual-Mode) & Admin Auth**: Full `rustls` TLS client (`--ca-cert` /
//!   `--insecure-tls`), remote password-protected Admin Console login (`--admin-token`), and
//!   optional dual-mode HTTP/HTTPS probe (`--test-dual-http`).
//! - **Web Extended Screen (`web`)**: HTTP/HTTPS passcode login, optional approval, RFC 6455
//!   WS/WSS `/ws/stream`, ISO BMFF fMP4 integrity checks, multi-viewer concurrency, P2P hello,
//!   tab visibility & PiP (`--pip-cycle`) pause/keep-alive cycles, live resolution/orientation
//!   switching, multi-screen hot-switching (`--switch-screens`), remote control input injection
//!   (click/drag/2-finger `wheel`/text/`viewer_cursor_mode`/clipboard), browser fault injection
//!   (`--inject-fault`), and login brute-force probe (`--bruteforce-probes`).
//! - **Legacy iPad (`ipad`)**: Both Wi-Fi Canal dual-channel AND USB PeerTalk single-stream
//!   multiplexed transport (`--transport usb`), `Handshake`, `AccessConfirmed`, `FrameReceived` /
//!   `PictureRendered` ACKs with configurable `--decode-delay-ms`, `Ping` RTT, `OrientationChange`,
//!   `ResolutionChange`, `StopStream`/`StartStream`, touch taps, and 4-corner edge gestures.
//! - **Diagnostics & Metrics Closed-Loop Assertions**: `--check-diagnostics` (forbid/expect tuning
//!   categories via `/api/admin/diagnostics/analyze`) and `--check-metrics` (Prometheus `/metrics`
//!   session-leak & brute-force counter assertions).
//! - **Long-Running Soak Mode (`soak`)**: Repeated Active -> Background Pause -> Idle Disconnect ->
//!   Wake Reconnect cycles with per-cycle FPS, diagnostics health, and zero-leak metric checks.
//! - **Real Media Verification & Preview**: Optional `--verify-decode` (`ffmpeg`) and `--preview` (`ffplay`).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use clap::{Args, Parser, Subcommand, ValueEnum};
use idis::protocol::annexb::is_self_contained_idr;
use idis::protocol::framing::{
    read_canal_block, read_pt_frame, write_canal_block, write_pt_frame, PT_FRAME_TYPE_DATA,
    PT_FRAME_TYPE_TELEMETRY,
};
use idis::protocol::keyed_archive::{archive, ArchivedValue};
use idis::protocol::messages::{MessagePacket, MessageType};
use idis::protocol::video::{parse_video_header, COMPRESSION_H264};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "client_sim",
    about = "End-to-end Web (HTTP/HTTPS/WS/WSS), iPad (Wi-Fi/USB PeerTalk), Matrix & Soak client simulator for idis"
)]
struct Cli {
    #[command(subcommand)]
    mode: SimMode,
}

#[derive(Subcommand, Debug)]
enum SimMode {
    /// Simulate 1..N Web Extended Screen browser viewers (/api/view/login + /ws/stream fMP4)
    Web(WebArgs),
    /// Simulate 1..N legacy iPad clients (Wi-Fi Canal or USB PeerTalk + H.264 Annex-B)
    Ipad(IpadArgs),
    /// Run a multi-profile 4D Pareto Scenario Matrix (`web`, `ipad`, or `usb`) and print a scorecard
    Matrix(MatrixArgs),
    /// Run a long-running Active -> Pause -> Idle -> Reconnect soak test with diagnostics & leak checks
    Soak(SoakArgs),
}

#[derive(Args, Debug, Clone, Default)]
struct TlsArgs {
    /// Accept self-signed / untrusted TLS certificates when connecting via https:// or wss://
    #[arg(long, default_value_t = false)]
    insecure_tls: bool,

    /// Custom CA certificate PEM file for verifying https:// / wss:// hosts
    #[arg(long)]
    ca_cert: Option<PathBuf>,
}

#[derive(Args, Debug, Clone, Default)]
struct VerificationArgs {
    /// Query `POST /api/admin/diagnostics/analyze` after the run and assert health/tuning expectations
    #[arg(long, default_value_t = false)]
    check_diagnostics: bool,

    /// Comma-separated tuning categories that MUST NOT appear in diagnostics (e.g. `client_decode_slow`)
    #[arg(long)]
    forbid_tuning: Option<String>,

    /// Comma-separated tuning categories that MUST appear in diagnostics (e.g. `browser_decode_pressure`)
    #[arg(long)]
    expect_tuning: Option<String>,

    /// Query `GET /metrics` after disconnect and assert active viewer/session gauges return to 0
    #[arg(long, default_value_t = false)]
    check_metrics: bool,
}

#[derive(Args, Debug, Clone)]
struct MatrixArgs {
    /// Target client protocol to benchmark (`web`, `ipad`, or `usb`)
    #[arg(long, default_value = "web")]
    target: String,

    /// Seconds per scenario profile
    #[arg(long, default_value_t = 6)]
    per_profile_secs: u64,

    /// Spin up an embedded loopback `idis` mock host automatically (zero external setup)
    #[arg(long, default_value_t = false)]
    self_host: bool,

    /// Admin URL for live Web/USB host (ignored when `--self-host` is set)
    #[arg(long, default_value = "http://127.0.0.1:8787")]
    admin_url: String,

    /// Admin password for protected remote Admin Console (`--web-admin-token`)
    #[arg(long)]
    admin_token: Option<String>,

    /// Viewing passcode for live Web host (ignored when `--self-host` is set)
    #[arg(long, default_value = "")]
    token: String,

    /// iPad/USB host for live host (ignored when `--self-host` is set)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// iPad telemetry port or USB PeerTalk port for live host (ignored when `--self-host` is set)
    #[arg(long, default_value_t = 56845)]
    port: u16,

    /// Enable real `ffmpeg` H.264/fMP4 decode verification across all matrix scenarios
    #[arg(long, default_value_t = false)]
    verify_decode: bool,

    /// Deterministic PRNG seed
    #[arg(long, default_value_t = 20261127)]
    seed: u64,

    /// Print JSON scorecard instead of Markdown table
    #[arg(long, default_value_t = false)]
    json_summary: bool,

    #[command(flatten)]
    tls: TlsArgs,

    #[command(flatten)]
    verify: VerificationArgs,
}

#[derive(Args, Debug, Clone)]
struct SoakArgs {
    /// Number of Active -> Pause -> Idle -> Reconnect soak cycles to execute
    #[arg(long, default_value_t = 3)]
    cycles: u32,

    /// Active streaming seconds per cycle
    #[arg(long, default_value_t = 4)]
    active_secs: u64,

    /// Background/visibility-paused seconds per cycle (0 = skip pause phase)
    #[arg(long, default_value_t = 2)]
    pause_secs: u64,

    /// Disconnected idle seconds between cycles (verifies zero leaked sessions in /metrics)
    #[arg(long, default_value_t = 2)]
    idle_secs: u64,

    /// Spin up an embedded loopback `idis` mock host automatically (zero external setup)
    #[arg(long, default_value_t = false)]
    self_host: bool,

    /// Admin Console URL for live host (ignored when `--self-host` is set)
    #[arg(long, default_value = "http://127.0.0.1:8787")]
    admin_url: String,

    /// Admin password for protected remote Admin Console
    #[arg(long)]
    admin_token: Option<String>,

    /// Explicit viewer URL (auto-discovered from Admin if omitted)
    #[arg(long)]
    viewer_url: Option<String>,

    /// Viewing passcode (`--web-view-token`)
    #[arg(long, default_value = "")]
    token: String,

    /// Exercise remote control (mouse, wheel, cursor mode, clipboard) during active phases
    #[arg(long, default_value_t = false)]
    control: bool,

    /// Comma-separated screens to hot-switch during active phases (e.g. `main,web`)
    #[arg(long)]
    switch_screens: Option<String>,

    /// Optional PiP toggle cycle `ON_SECS:OFF_SECS` during active phases
    #[arg(long)]
    pip_cycle: Option<String>,

    /// Weak-network profile to apply during soak
    #[arg(long, value_enum, default_value_t = NetProfile::Lan)]
    net_profile: NetProfile,

    /// Enable real `ffmpeg` decode verification
    #[arg(long, default_value_t = false)]
    verify_decode: bool,

    /// Deterministic PRNG seed
    #[arg(long, default_value_t = 20261211)]
    seed: u64,

    /// Print JSON scorecard instead of Markdown table
    #[arg(long, default_value_t = false)]
    json_summary: bool,

    #[command(flatten)]
    tls: TlsArgs,

    #[command(flatten)]
    verify: VerificationArgs,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum DevicePreset {
    IpadAir,
    IpadMini,
    IpadPro11,
    IpadPro13,
    Hd,
    Fhd,
    Qhd,
    Phone,
    Uhd4k,
}

impl DevicePreset {
    fn dimensions(self) -> (u32, u32) {
        match self {
            DevicePreset::IpadAir | DevicePreset::IpadMini => (2048, 1536),
            DevicePreset::IpadPro11 => (2388, 1668),
            DevicePreset::IpadPro13 => (2732, 2048),
            DevicePreset::Hd => (1280, 720),
            DevicePreset::Fhd => (1920, 1080),
            DevicePreset::Qhd => (2560, 1440),
            DevicePreset::Phone => (1170, 2532),
            DevicePreset::Uhd4k => (3840, 2160),
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            DevicePreset::IpadAir => "Sim iPad Air",
            DevicePreset::IpadMini => "Sim iPad mini",
            DevicePreset::IpadPro11 => "Sim iPad Pro 11",
            DevicePreset::IpadPro13 => "Sim iPad Pro 13",
            DevicePreset::Hd => "Sim 720p",
            DevicePreset::Fhd => "Sim 1080p",
            DevicePreset::Qhd => "Sim 1440p",
            DevicePreset::Phone => "Sim Phone",
            DevicePreset::Uhd4k => "Sim 4K",
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum NetProfile {
    /// Clean LAN (0ms delay, unlimited bandwidth, no stalls)
    Lan,
    /// Wi-Fi 802.11 PSM idle wakeup latency (180ms +-30ms, unlimited bw, 0% drops/stalls)
    WifiPsm,
    /// Congested Wi-Fi (35ms +-25ms, 8 Mbps, 3% 250ms burst stalls)
    WifiBusy,
    /// Weak/far Wi-Fi (90ms +-60ms, 3 Mbps, 8% 500ms burst stalls)
    WifiWeak,
    /// Mobile hotspot / cellular (140ms +-80ms, 1.5 Mbps, 10% 700ms burst stalls)
    Cellular,
    /// Frequent roaming stalls (45ms +-40ms, 4 Mbps, 15% 900ms burst stalls)
    LossyBurst,
    /// Non-stationary wave: clean LAN -> weak Wi-Fi -> clean LAN recovery
    RecoveryWave,
}

#[derive(Debug, Clone, Copy)]
struct EffectiveNetConfig {
    latency_ms: u64,
    jitter_ms: u64,
    bandwidth_kbps: u64,
    stall_prob: f64,
    stall_ms: u64,
    drop_ack_rate: f64,
}

impl NetProfile {
    fn defaults(self) -> EffectiveNetConfig {
        match self {
            NetProfile::Lan => EffectiveNetConfig {
                latency_ms: 0,
                jitter_ms: 0,
                bandwidth_kbps: 0,
                stall_prob: 0.0,
                stall_ms: 0,
                drop_ack_rate: 0.0,
            },
            NetProfile::WifiPsm => EffectiveNetConfig {
                latency_ms: 180,
                jitter_ms: 30,
                bandwidth_kbps: 0,
                stall_prob: 0.0,
                stall_ms: 0,
                drop_ack_rate: 0.0,
            },
            NetProfile::WifiBusy => EffectiveNetConfig {
                latency_ms: 35,
                jitter_ms: 25,
                bandwidth_kbps: 8_000,
                stall_prob: 0.03,
                stall_ms: 250,
                drop_ack_rate: 0.0,
            },
            NetProfile::WifiWeak => EffectiveNetConfig {
                latency_ms: 90,
                jitter_ms: 60,
                bandwidth_kbps: 3_000,
                stall_prob: 0.08,
                stall_ms: 500,
                drop_ack_rate: 0.02,
            },
            NetProfile::Cellular => EffectiveNetConfig {
                latency_ms: 140,
                jitter_ms: 80,
                bandwidth_kbps: 1_500,
                stall_prob: 0.10,
                stall_ms: 700,
                drop_ack_rate: 0.03,
            },
            NetProfile::LossyBurst => EffectiveNetConfig {
                latency_ms: 45,
                jitter_ms: 40,
                bandwidth_kbps: 4_000,
                stall_prob: 0.15,
                stall_ms: 900,
                drop_ack_rate: 0.05,
            },
            NetProfile::RecoveryWave => EffectiveNetConfig {
                latency_ms: 70,
                jitter_ms: 40,
                bandwidth_kbps: 3_500,
                stall_prob: 0.05,
                stall_ms: 300,
                drop_ack_rate: 0.01,
            },
        }
    }
}

#[derive(Args, Debug, Clone)]
struct CommonArgs {
    /// Device resolution preset
    #[arg(long, value_enum, default_value_t = DevicePreset::IpadAir)]
    preset: DevicePreset,

    /// Explicit initial resolution `WxH` (overrides `--preset`, e.g. `1920x1080`)
    #[arg(long)]
    res: Option<String>,

    /// Comma-separated resolution sequence to cycle through (e.g. `1280x720,1920x1080,1080x1920`)
    #[arg(long)]
    cycle_res: Option<String>,

    /// Rotate orientation (swap W/H) or advance `--cycle-res` every N seconds (0 = disabled)
    #[arg(long, default_value_t = 0)]
    rotate_every: u64,

    /// Weak-network emulation preset
    #[arg(long, value_enum, default_value_t = NetProfile::Lan)]
    net_profile: NetProfile,

    /// Override artificial base latency (ms)
    #[arg(long)]
    latency_ms: Option<u64>,

    /// Override artificial jitter (+-ms)
    #[arg(long)]
    jitter_ms: Option<u64>,

    /// Override simulated receive bandwidth cap in kbps (0 = unlimited)
    #[arg(long)]
    bandwidth_kbps: Option<u64>,

    /// Override per-frame burst stall probability (0.0..=1.0)
    #[arg(long)]
    stall_prob: Option<f64>,

    /// Override burst stall duration (ms)
    #[arg(long)]
    stall_ms: Option<u64>,

    /// Override simulated dropped-ACK probability in iPad mode (0.0..=1.0)
    #[arg(long)]
    drop_ack_rate: Option<f64>,

    /// Disconnect and reconnect every N seconds (0 = disabled)
    #[arg(long, default_value_t = 0)]
    reconnect_every: u64,

    /// Deterministic PRNG seed for reproducible jitter/stall runs
    #[arg(long, default_value_t = 20261127)]
    seed: u64,

    /// Number of concurrent simulated clients
    #[arg(long, default_value_t = 1)]
    clients: usize,

    /// Test duration in seconds (0 = run until Ctrl-C)
    #[arg(long, default_value_t = 15)]
    duration: u64,

    /// Fail with non-zero exit code if fewer than N video frames/segments are received
    #[arg(long, default_value_t = 1)]
    min_frames: u64,

    /// Pipe received H.264 / fMP4 stream into `ffmpeg -v error ... -f null -` for real decode verification
    #[arg(long, default_value_t = false)]
    verify_decode: bool,

    /// Launch `ffplay` to preview client #0's live decoded video in a window
    #[arg(long, default_value_t = false)]
    preview: bool,

    /// Path to `ffmpeg` binary (used by `--verify-decode`)
    #[arg(long, default_value = "ffmpeg")]
    ffmpeg_path: String,

    /// Path to `ffplay` binary (used by `--preview`)
    #[arg(long, default_value = "ffplay")]
    ffplay_path: String,

    /// Print machine-readable JSON summary on exit
    #[arg(long, default_value_t = false)]
    json_summary: bool,

    /// Exit non-zero on any protocol/integrity warning (e.g. non-IDR after reset, tfdt regression, decode error)
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    strict: bool,
}

impl CommonArgs {
    fn resolve_net(&self) -> EffectiveNetConfig {
        let mut cfg = self.net_profile.defaults();
        if let Some(v) = self.latency_ms {
            cfg.latency_ms = v;
        }
        if let Some(v) = self.jitter_ms {
            cfg.jitter_ms = v;
        }
        if let Some(v) = self.bandwidth_kbps {
            cfg.bandwidth_kbps = v;
        }
        if let Some(v) = self.stall_prob {
            cfg.stall_prob = v.clamp(0.0, 1.0);
        }
        if let Some(v) = self.stall_ms {
            cfg.stall_ms = v;
        }
        if let Some(v) = self.drop_ack_rate {
            cfg.drop_ack_rate = v.clamp(0.0, 1.0);
        }
        cfg
    }

    fn resolve_initial_res(&self) -> Result<(u32, u32)> {
        if let Some(ref s) = self.res {
            parse_resolution(s)
        } else {
            let cycle = self.resolve_cycle_res()?;
            if let Some(&first) = cycle.first() {
                Ok(first)
            } else {
                Ok(self.preset.dimensions())
            }
        }
    }

    fn resolve_cycle_res(&self) -> Result<Vec<(u32, u32)>> {
        let Some(ref raw) = self.cycle_res else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.push(parse_resolution(trimmed)?);
            }
        }
        Ok(out)
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum IpadTransport {
    /// Wi-Fi dual-channel Canal TCP (telemetry + data ports)
    Wifi,
    /// USB PeerTalk single-stream multiplexed framing (PT_FRAME_TYPE_TELEMETRY + PT_FRAME_TYPE_DATA)
    Usb,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum SimEdgeSlot {
    /// Left-top swipe right
    Lt,
    /// Left-bottom swipe right
    Lb,
    /// Right-top swipe left
    Rt,
    /// Right-bottom swipe left
    Rb,
}

#[derive(Args, Debug, Clone)]
struct WebArgs {
    /// Viewer base URL (e.g. `http://127.0.0.1:54321` or `https://host:54321`). Auto-discovered from `--admin-url` if omitted.
    #[arg(long)]
    viewer_url: Option<String>,

    /// Admin Console base URL (e.g. `http://127.0.0.1:8787` or `https://host:8787`)
    #[arg(long, default_value = "http://127.0.0.1:8787")]
    admin_url: String,

    /// Admin Console password (`--web-admin-token`) for remote authenticated Admin API access
    #[arg(long)]
    admin_token: Option<String>,

    /// Viewing passcode configured in `idis` (`--web-view-token`)
    #[arg(long, default_value = "")]
    token: String,

    /// Request LAN approval via `POST /api/view/request-approval` after login
    #[arg(long, default_value_t = false)]
    request_approval: bool,

    /// Send `p2p_hello` capability announcement on WebSocket connect to exercise P2P relay tree
    #[arg(long, default_value_t = false)]
    p2p_hello: bool,

    /// Simulate tab backgrounding cycle `VISIBLE_SECS:HIDDEN_SECS` (e.g. `6:4`)
    #[arg(long)]
    visibility_cycle: Option<String>,

    /// Simulate Picture-in-Picture toggle cycle `ON_SECS:OFF_SECS` (e.g. `4:3`)
    #[arg(long)]
    pip_cycle: Option<String>,

    /// Grant remote control via Admin API and inject click/drag/wheel/text/cursor-mode events
    #[arg(long, default_value_t = false)]
    control: bool,

    /// Seconds between synthetic remote-control actions when `--control` is enabled
    #[arg(long, default_value_t = 2)]
    input_every: u64,

    /// Also exercise `clipboard_read` / `clipboard_write` roundtrip when `--control` is enabled
    #[arg(long, default_value_t = false)]
    test_clipboard: bool,

    /// Comma-separated target screen IDs to hot-switch via Admin API (e.g. `main,web`)
    #[arg(long)]
    switch_screens: Option<String>,

    /// Seconds between screen hot-switches when `--switch-screens` is set
    #[arg(long, default_value_t = 4)]
    switch_every: u64,

    /// Inject a simulated browser fault via `POST /api/debug/event` (e.g. `tab_crash`, `mse_quota`, `pip_black_frame`)
    #[arg(long)]
    inject_fault: Option<String>,

    /// Fire N intentionally wrong login attempts before valid login to test rate-limiting & brute-force metrics
    #[arg(long, default_value_t = 0)]
    bruteforce_probes: u32,

    /// Probe plain HTTP against a TLS viewer/admin listener to verify dual-mode HTTP/HTTPS behavior
    #[arg(long, default_value_t = false)]
    test_dual_http: bool,

    #[command(flatten)]
    tls: TlsArgs,

    #[command(flatten)]
    verify: VerificationArgs,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args, Debug, Clone)]
struct IpadArgs {
    /// Transport protocol (`wifi` = Canal dual-TCP, `usb` = PeerTalk single-stream multiplexed)
    #[arg(long, value_enum, default_value_t = IpadTransport::Wifi)]
    transport: IpadTransport,

    /// Target `idis` host IP or hostname
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Target `idis` Wi-Fi telemetry port (or PeerTalk port when `--transport usb`)
    #[arg(long, default_value_t = 56845)]
    port: u16,

    /// Optional Admin Console URL for post-run `--check-diagnostics` / `--check-metrics`
    #[arg(long)]
    admin_url: Option<String>,

    /// Optional Admin Console password (`--web-admin-token`)
    #[arg(long)]
    admin_token: Option<String>,

    /// Simulated client protocol version (`5` = 17B header with bytes_per_row, `4` = 13B header)
    #[arg(long, default_value_t = 5)]
    proto: u32,

    /// Base device UID prefix (each concurrent client appends `-<idx>`)
    #[arg(long, default_value = "sim-ipad-uid")]
    uid: String,

    /// Simulated device display name
    #[arg(long)]
    name: Option<String>,

    /// Simulated iOS version reported in handshake
    #[arg(long, default_value = "12.5.8")]
    ios_version: String,

    /// Send synthetic touch tap events every N seconds (0 = disabled)
    #[arg(long, default_value_t = 0)]
    send_touch_every: u64,

    /// Inject an authentic iPad 4-corner edge-swipe gesture every N seconds (0 = disabled)
    #[arg(long, default_value_t = 0)]
    edge_gesture_every: u64,

    /// Edge-gesture corner slot (`lt`, `lb`, `rt`, `rb`)
    #[arg(long, value_enum, default_value_t = SimEdgeSlot::Lt)]
    edge_gesture_slot: SimEdgeSlot,

    /// Deterministic per-frame hardware-decoder hold delay (ms) before sending `FrameReceived` ACK
    #[arg(long, default_value_t = 0)]
    decode_delay_ms: u64,

    /// Send `StopStream` / `StartStream` pause cycle `ACTIVE_SECS:PAUSE_SECS` (e.g. `6:3`)
    #[arg(long)]
    pause_cycle: Option<String>,

    /// Send periodic `Ping` requests every N seconds (0 = disabled)
    #[arg(long, default_value_t = 3)]
    ping_every: u64,

    #[command(flatten)]
    tls: TlsArgs,

    #[command(flatten)]
    verify: VerificationArgs,

    #[command(flatten)]
    common: CommonArgs,
}

fn parse_resolution(spec: &str) -> Result<(u32, u32)> {
    let lower = spec.trim().to_ascii_lowercase();
    let (w_s, h_s) = lower
        .split_once('x')
        .ok_or_else(|| anyhow!("invalid resolution {spec:?}, expected WxH (e.g. 1920x1080)"))?;
    let w: u32 = w_s.trim().parse().with_context(|| format!("invalid width in {spec:?}"))?;
    let h: u32 = h_s.trim().parse().with_context(|| format!("invalid height in {spec:?}"))?;
    if w < 320 || h < 240 || w > 8192 || h > 8192 {
        bail!("resolution {w}x{h} out of supported range [320x240..8192x8192]");
    }
    Ok((w & !1, h & !1))
}

fn parse_cycle_pair(spec: &str) -> Result<(Duration, Duration)> {
    let (a, b) = spec
        .trim()
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid cycle spec {spec:?}, expected ACTIVE_SECS:IDLE_SECS"))?;
    let s1: u64 = a.trim().parse().context("invalid first cycle duration")?;
    let s2: u64 = b.trim().parse().context("invalid second cycle duration")?;
    if s1 == 0 || s2 == 0 {
        bail!("cycle durations must both be >= 1s");
    }
    Ok((Duration::from_secs(s1), Duration::from_secs(s2)))
}

/// Deterministic fast xorshift64* PRNG for reproducible jitter/stall/drop simulation.
#[derive(Debug, Clone)]
struct SimRng {
    state: u64,
}

impl SimRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
}

/// Token-bucket + latency/jitter/stall weak-network shaper applied on the simulated client side.
struct WeakNetShaper {
    cfg: EffectiveNetConfig,
    rng: SimRng,
    next_bw_ready: Instant,
    stalls_injected: u64,
    dropped_acks: u64,
}

impl WeakNetShaper {
    fn new(cfg: EffectiveNetConfig, seed: u64) -> Self {
        Self {
            cfg,
            rng: SimRng::new(seed),
            next_bw_ready: Instant::now(),
            stalls_injected: 0,
            dropped_acks: 0,
        }
    }

    fn compute_delay(&mut self) -> Duration {
        let base = self.cfg.latency_ms as i64;
        let jit = if self.cfg.jitter_ms > 0 {
            let span = (self.cfg.jitter_ms * 2 + 1) as i64;
            (self.rng.next_u64() % span as u64) as i64 - self.cfg.jitter_ms as i64
        } else {
            0
        };
        let mut total_ms = (base + jit).max(0) as u64;
        if self.cfg.stall_prob > 0.0 && self.cfg.stall_ms > 0 && self.rng.next_f64() < self.cfg.stall_prob {
            self.stalls_injected += 1;
            total_ms = total_ms.saturating_add(self.cfg.stall_ms);
        }
        Duration::from_millis(total_ms)
    }

    /// Pace reception of `bytes` according to `bandwidth_kbps` + optional burst stall.
    fn pace_receive(&mut self, bytes: usize, stop: &AtomicBool) {
        if self.cfg.bandwidth_kbps > 0 && bytes > 0 {
            let bits = (bytes as u128) * 8;
            let micros = (bits * 1_000) / (self.cfg.bandwidth_kbps as u128).max(1);
            let now = Instant::now();
            let base = if self.next_bw_ready > now {
                self.next_bw_ready
            } else {
                now
            };
            let target = base + Duration::from_micros(micros as u64);
            self.next_bw_ready = target;
            if target > now {
                sleep_interruptible(target - now, stop);
            }
        }
        if self.cfg.stall_prob > 0.0
            && self.cfg.stall_ms > 0
            && self.rng.next_f64() < self.cfg.stall_prob
        {
            self.stalls_injected += 1;
            sleep_interruptible(Duration::from_millis(self.cfg.stall_ms), stop);
        }
    }

    fn should_drop_ack(&mut self) -> bool {
        if self.cfg.drop_ack_rate > 0.0 && self.rng.next_f64() < self.cfg.drop_ack_rate {
            self.dropped_acks += 1;
            true
        } else {
            false
        }
    }
}

fn sleep_interruptible(dur: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + dur;
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(25));
        thread::sleep(step);
    }
}

/// Optional real decoder (`ffmpeg -f <fmt> -i pipe:0 -f null -`) or preview (`ffplay`) sink.
struct MediaPipeSink {
    child: Child,
    stdin: Option<ChildStdin>,
    stderr_lines: Arc<Mutex<Vec<String>>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    kind: &'static str,
}

impl MediaPipeSink {
    fn spawn_verifier(ffmpeg_path: &str, input_format: &str) -> Result<Self> {
        let mut cmd = Command::new(ffmpeg_path);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-f",
            input_format,
            "-i",
            "pipe:0",
            "-f",
            "null",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn ffmpeg verifier ({ffmpeg_path:?})"))?;
        let stdin = child.stdin.take();
        let stderr = child.stderr.take();
        let stderr_lines = Arc::new(Mutex::new(Vec::new()));
        let lines_bg = stderr_lines.clone();
        let stderr_thread = stderr.map(|err| {
            thread::spawn(move || {
                let reader = BufReader::new(err);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim().to_string();
                    if !trimmed.is_empty() {
                        if let Ok(mut guard) = lines_bg.lock() {
                            if guard.len() < 64 {
                                guard.push(trimmed);
                            }
                        }
                    }
                }
            })
        });

        Ok(Self {
            child,
            stdin,
            stderr_lines,
            stderr_thread,
            kind: "ffmpeg-verify",
        })
    }

    fn spawn_preview(ffplay_path: &str, input_format: &str, title: &str) -> Result<Self> {
        let mut cmd = Command::new(ffplay_path);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-fflags",
            "nobuffer",
            "-flags",
            "low_delay",
            "-framedrop",
            "-window_title",
            title,
            "-f",
            input_format,
            "-i",
            "pipe:0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn ffplay preview ({ffplay_path:?})"))?;
        let stdin = child.stdin.take();
        Ok(Self {
            child,
            stdin,
            stderr_lines: Arc::new(Mutex::new(Vec::new())),
            stderr_thread: None,
            kind: "ffplay-preview",
        })
    }

    fn write_bytes(&mut self, data: &[u8]) {
        if let Some(ref mut sin) = self.stdin {
            if sin.write_all(data).is_err() {
                self.stdin = None;
            }
        }
    }

    fn finish(mut self) -> Vec<String> {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
        let errs = self.stderr_lines.lock().map(|g| g.clone()).unwrap_or_default();
        if !errs.is_empty() {
            eprintln!("[{}] stderr reported {} error(s)", self.kind, errs.len());
        }
        errs
    }
}

#[derive(Debug, Default, Clone, Serialize)]
struct ClientSummary {
    client_index: usize,
    mode: String,
    elapsed_secs: f64,
    frames_received: u64,
    keyframes_received: u64,
    idr_ratio: f64,
    init_segments: u64,
    bytes_received: u64,
    avg_fps: f64,
    avg_mbps: f64,
    resolutions_seen: Vec<String>,
    rotations_sent: u64,
    screen_switches: u64,
    control_inputs_sent: u64,
    edge_gestures_sent: u64,
    clipboard_acks: u64,
    pip_toggles: u64,
    faults_injected: u64,
    bruteforce_429s: u64,
    reconnects: u64,
    pings_ok: u64,
    avg_ping_rtt_ms: f64,
    frame_gap_p50_ms: u64,
    frame_gap_p95_ms: u64,
    frame_gap_p99_ms: u64,
    max_frame_gap_ms: u64,
    stall_ratio_pct: f64,
    leaked_paused_frames: u64,
    stalls_injected: u64,
    dropped_acks: u64,
    integrity_errors: Vec<String>,
    decode_errors: Vec<String>,
}

fn finalize_gap_percentiles(summary: &mut ClientSummary, gaps: &mut [u64]) {
    if summary.frames_received > 0 {
        summary.idr_ratio =
            ((summary.keyframes_received as f64 / summary.frames_received as f64) * 1000.0).round()
                / 1000.0;
    }
    if gaps.is_empty() {
        return;
    }
    gaps.sort_unstable();
    let pct = |p: usize| -> u64 {
        let idx = ((gaps.len() - 1) * p) / 100;
        gaps[idx]
    };
    summary.frame_gap_p50_ms = pct(50);
    summary.frame_gap_p95_ms = pct(95);
    summary.frame_gap_p99_ms = pct(99);
    let total_ms: u64 = gaps.iter().copied().sum();
    let stall_ms: u64 = gaps.iter().copied().filter(|&g| g > 120).sum();
    if total_ms > 0 {
        summary.stall_ratio_pct = ((stall_ms as f64 / total_ms as f64) * 1000.0).round() / 10.0;
    }
}

#[derive(Debug, Default, Clone, Serialize)]
struct DiagnosticsCheckReport {
    overall_status: String,
    root_causes: Vec<String>,
    tuning_categories: Vec<String>,
    assertion_errors: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
struct MetricsCheckReport {
    active_web_viewers: Option<f64>,
    active_ipad_sessions: Option<f64>,
    bruteforce_failures: Option<f64>,
    bruteforce_rate_limited: Option<f64>,
    assertion_errors: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RunSummary {
    mode: String,
    net_profile: String,
    clients: Vec<ClientSummary>,
    total_frames: u64,
    total_bytes: u64,
    total_integrity_errors: usize,
    total_decode_errors: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<DiagnosticsCheckReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<MetricsCheckReport>,
    passed: bool,
}

// ---------------------------------------------------------------------------
// ISO BMFF fMP4 inspection helpers (for Web Extended Screen verification)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Fmp4SegmentInfo {
    top_boxes: Vec<[u8; 4]>,
    tfdt: Option<u64>,
    is_sync_sample: Option<bool>,
}

fn iter_mp4_boxes(data: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let size = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let kind = [data[off + 4], data[off + 5], data[off + 6], data[off + 7]];
        if size < 8 || off + size > data.len() {
            break;
        }
        out.push((kind, &data[off + 8..off + size]));
        off += size;
    }
    out
}

fn inspect_fmp4_segment(data: &[u8]) -> Fmp4SegmentInfo {
    let mut info = Fmp4SegmentInfo::default();
    for (kind, body) in iter_mp4_boxes(data) {
        info.top_boxes.push(kind);
        if &kind == b"moof" {
            for (ckind, cbody) in iter_mp4_boxes(body) {
                if &ckind == b"traf" {
                    for (tkind, tbody) in iter_mp4_boxes(cbody) {
                        if &tkind == b"tfdt" && tbody.len() >= 8 {
                            let ver = tbody[0];
                            if ver == 1 && tbody.len() >= 12 {
                                info.tfdt = Some(u64::from_be_bytes([
                                    tbody[4], tbody[5], tbody[6], tbody[7], tbody[8], tbody[9],
                                    tbody[10], tbody[11],
                                ]));
                            } else if ver == 0 {
                                info.tfdt = Some(u32::from_be_bytes([
                                    tbody[4], tbody[5], tbody[6], tbody[7],
                                ]) as u64);
                            }
                        } else if &tkind == b"trun" && tbody.len() >= 12 {
                            let flags = ((tbody[1] as u32) << 16)
                                | ((tbody[2] as u32) << 8)
                                | (tbody[3] as u32);
                            // Standard idis trun flags = 0x000701:
                            // data_offset(4B) + sample_duration(4B) + sample_size(4B) + sample_flags(4B)
                            let mut pos = 8usize; // version+flags(4) + sample_count(4)
                            if (flags & 0x000001) != 0 {
                                pos += 4; // data_offset
                            }
                            if (flags & 0x000004) != 0 && pos + 4 <= tbody.len() {
                                let sf = u32::from_be_bytes([
                                    tbody[pos],
                                    tbody[pos + 1],
                                    tbody[pos + 2],
                                    tbody[pos + 3],
                                ]);
                                info.is_sync_sample = Some((sf & 0x0101_0000) == 0);
                            } else {
                                if (flags & 0x000100) != 0 {
                                    pos += 4; // sample_duration
                                }
                                if (flags & 0x000200) != 0 {
                                    pos += 4; // sample_size
                                }
                                if (flags & 0x000400) != 0 && pos + 4 <= tbody.len() {
                                    let sf = u32::from_be_bytes([
                                        tbody[pos],
                                        tbody[pos + 1],
                                        tbody[pos + 2],
                                        tbody[pos + 3],
                                    ]);
                                    info.is_sync_sample = Some((sf & 0x0101_0000) == 0);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    info
}

// ---------------------------------------------------------------------------
// Std + Rustls HTTP/1.1 & RFC 6455 WebSocket Client (HTTP/HTTPS + WS/WSS)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoCertVerify;

impl rustls::client::danger::ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_tls_client_config(tls: &TlsArgs) -> Result<Arc<rustls::ClientConfig>> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow!("rustls protocol version init failed: {e}"))?;

    if tls.insecure_tls {
        let cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded = 0usize;
    let mut load_pem_file = |path: &std::path::Path| -> Result<usize> {
        let iter = rustls::pki_types::CertificateDer::pem_file_iter(path)
            .with_context(|| format!("failed to open CA PEM {}", path.display()))?;
        let mut count = 0usize;
        for cert in iter {
            let der = cert.with_context(|| format!("invalid PEM cert in {}", path.display()))?;
            if roots.add(der).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    };
    if let Some(ref ca) = tls.ca_cert {
        loaded += load_pem_file(ca)?;
    } else {
        for candidate in [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            let p = std::path::Path::new(candidate);
            if p.is_file() {
                if let Ok(n) = load_pem_file(p) {
                    loaded += n;
                    if loaded > 0 {
                        break;
                    }
                }
            }
        }
    }
    if loaded == 0 {
        bail!(
            "no TLS root CA certificates found; pass --ca-cert <PEM> or --insecure-tls for self-signed/dev certs"
        );
    }
    let cfg = builder.with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(cfg))
}

enum SimStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl SimStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            SimStream::Plain(s) => s.set_read_timeout(dur),
            SimStream::Tls(s) => s.sock.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            SimStream::Plain(s) => s.set_write_timeout(dur),
            SimStream::Tls(s) => s.sock.set_write_timeout(dur),
        }
    }
}

impl Read for SimStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            SimStream::Plain(s) => s.read(buf),
            SimStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for SimStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            SimStream::Plain(s) => s.write(buf),
            SimStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SimStream::Plain(s) => s.flush(),
            SimStream::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    is_tls: bool,
    host: String,
    port: u16,
    origin: String,
    host_header: String,
}

impl ParsedHttpUrl {
    fn with_plain_http(&self) -> Self {
        Self {
            is_tls: false,
            host: self.host.clone(),
            port: self.port,
            origin: format!("http://{}", self.host_header),
            host_header: self.host_header.clone(),
        }
    }
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, r)
    } else {
        bail!("only http://, https://, ws://, or wss:// URLs are supported, got {raw:?}");
    };
    let default_port = if is_tls { 443 } else { 80 };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some(bracket) = authority.strip_prefix('[') {
        let (h, after) = bracket
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 URL {raw:?}"))?;
        let p = after
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()?
            .unwrap_or(default_port);
        (h.to_string(), p)
    } else if let Some((h, p_s)) = authority.rsplit_once(':') {
        (h.to_string(), p_s.parse::<u16>()?)
    } else {
        (authority.to_string(), default_port)
    };
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let scheme = if is_tls { "https" } else { "http" };
    Ok(ParsedHttpUrl {
        is_tls,
        host,
        port,
        origin: format!("{scheme}://{host_header}"),
        host_header,
    })
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addr: SocketAddr = (host, port)
        .to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .or_else(|| (host, port).to_socket_addrs().ok().and_then(|mut it| it.next()))
        .ok_or_else(|| anyhow!("failed to resolve {host}:{port}"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("failed to connect to {addr}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn connect_sim_stream(
    url: &ParsedHttpUrl,
    tls: &TlsArgs,
    timeout: Duration,
) -> Result<SimStream> {
    let tcp = connect_tcp(&url.host, url.port, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    if !url.is_tls {
        return Ok(SimStream::Plain(tcp));
    }
    let tls_cfg = build_tls_client_config(tls)?;
    let sni = rustls::pki_types::ServerName::try_from(url.host.clone())
        .map_err(|_| anyhow!("invalid TLS SNI server name: {:?}", url.host))?;
    let conn = rustls::ClientConnection::new(tls_cfg, sni)
        .map_err(|e| anyhow!("rustls ClientConnection failed: {e}"))?;
    let mut owned = rustls::StreamOwned::new(conn, tcp);
    owned
        .conn
        .complete_io(&mut owned.sock)
        .with_context(|| format!("TLS handshake failed with {}", url.origin))?;
    Ok(SimStream::Tls(Box::new(owned)))
}

struct HttpResp {
    status: u16,
    set_cookies: Vec<String>,
    location: Option<String>,
    body: Vec<u8>,
}

fn http_request(
    url: &ParsedHttpUrl,
    tls: &TlsArgs,
    method: &str,
    path: &str,
    cookies: &BTreeMap<String, String>,
    json_body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<HttpResp> {
    let mut stream = connect_sim_stream(url, tls, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let body_bytes = json_body.map(|v| v.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nConnection: close\r\n",
        url.host_header, url.origin
    );
    if !cookies.is_empty() {
        let cookie_hdr: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
        req.push_str(&format!("Cookie: {}\r\n", cookie_hdr.join("; ")));
    }
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from {}{path}", url.origin))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut set_cookies = Vec::new();
    let mut location = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("set-cookie") {
                set_cookies.push(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
            }
        }
    }
    Ok(HttpResp {
        status,
        set_cookies,
        location,
        body: raw[split + 4..].to_vec(),
    })
}

fn absorb_cookies(jar: &mut BTreeMap<String, String>, set_cookies: &[String]) {
    for sc in set_cookies {
        if let Some(pair) = sc.split(';').next() {
            if let Some((k, v)) = pair.split_once('=') {
                jar.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
}

fn ws_connect(
    url: &ParsedHttpUrl,
    tls: &TlsArgs,
    path: &str,
    cookies: &BTreeMap<String, String>,
    seed: u64,
) -> Result<SimStream> {
    let mut stream = connect_sim_stream(url, tls, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut rng = SimRng::new(seed);
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
    nonce[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
    let key = base64::engine::general_purpose::STANDARD.encode(nonce);

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n",
        url.host_header, url.origin
    );
    if !cookies.is_empty() {
        let cookie_hdr: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
        req.push_str(&format!("Cookie: {}\r\n", cookie_hdr.join("; ")));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    // Read response headers byte-by-byte so we never over-read the first WebSocket frame.
    let mut head = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b)?;
        head.push(b[0]);
        if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if head.len() > 16 * 1024 {
            bail!("WebSocket handshake header too large");
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let first_line = head_str.lines().next().unwrap_or("");
    if !first_line.contains(" 101 ") {
        bail!("WebSocket upgrade rejected: {first_line}");
    }
    Ok(stream)
}

fn ws_write_client_frame(
    stream: &mut SimStream,
    opcode: u8,
    payload: &[u8],
    mask_key: [u8; 4],
) -> Result<()> {
    let mut hdr = Vec::with_capacity(14);
    hdr.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        hdr.push(0x80 | (len as u8));
    } else if len <= 65535 {
        hdr.push(0x80 | 126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(0x80 | 127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    hdr.extend_from_slice(&mask_key);
    let mut masked = Vec::with_capacity(len);
    for (i, &b) in payload.iter().enumerate() {
        masked.push(b ^ mask_key[i & 3]);
    }
    stream.write_all(&hdr)?;
    stream.write_all(&masked)?;
    stream.flush()?;
    Ok(())
}

enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close(Option<u16>),
}

fn read_exact_mid_frame(
    stream: &mut SimStream,
    buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "mid-frame WebSocket read deadline exceeded",
            ));
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-WebSocket frame",
                ));
            }
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn ws_read_server_frame(stream: &mut SimStream) -> std::io::Result<WsFrame> {
    let mut h2 = [0u8; 2];
    // Only allow WouldBlock/TimedOut at byte 0; once byte 0 is consumed, finish the entire
    // frame within a 10s deadline or return UnexpectedEof so callers never desync framing!
    loop {
        match stream.read(&mut h2[0..1]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket stream closed cleanly",
                ));
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let dl = Instant::now() + Duration::from_secs(10);
    read_exact_mid_frame(stream, &mut h2[1..2], dl)?;
    let opcode = h2[0] & 0x0F;
    let masked = (h2[1] & 0x80) != 0;
    let len_code = h2[1] & 0x7F;
    let len: usize = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut b = [0u8; 2];
            read_exact_mid_frame(stream, &mut b, dl)?;
            u16::from_be_bytes(b) as usize
        }
        _ => {
            let mut b = [0u8; 8];
            read_exact_mid_frame(stream, &mut b, dl)?;
            u64::from_be_bytes(b) as usize
        }
    };
    let mask = if masked {
        let mut m = [0u8; 4];
        read_exact_mid_frame(stream, &mut m, dl)?;
        Some(m)
    } else {
        None
    };
    if len > 32 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("WebSocket frame too large: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_mid_frame(stream, &mut payload, dl)?;
    }
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    match opcode {
        0x1 => Ok(WsFrame::Text(String::from_utf8_lossy(&payload).to_string())),
        0x2 => Ok(WsFrame::Binary(payload)),
        0x8 => {
            let code = if payload.len() >= 2 {
                Some(u16::from_be_bytes([payload[0], payload[1]]))
            } else {
                None
            };
            Ok(WsFrame::Close(code))
        }
        0x9 => Ok(WsFrame::Ping(payload)),
        0xA => Ok(WsFrame::Pong),
        _ => Ok(WsFrame::Binary(payload)),
    }
}

// ---------------------------------------------------------------------------
// Legacy iPad Protocol Helpers
// ---------------------------------------------------------------------------

fn build_ipad_handshake(
    uid: &str,
    name: &str,
    ios_version: &str,
    w: u32,
    h: u32,
    proto: u32,
) -> Result<Vec<u8>> {
    let mut dict = BTreeMap::new();
    dict.insert("uniqueIdentifier".to_string(), ArchivedValue::String(uid.to_string()));
    dict.insert("name".to_string(), ArchivedValue::String(name.to_string()));
    dict.insert("model".to_string(), ArchivedValue::String("iPad Air".to_string()));
    dict.insert("systemName".to_string(), ArchivedValue::String("iPhone OS".to_string()));
    dict.insert(
        "systemVersion".to_string(),
        ArchivedValue::String(ios_version.to_string()),
    );
    dict.insert("clientVersion".to_string(), ArchivedValue::String("6.2.0".to_string()));
    dict.insert(
        "clientDataProtocolVersionKey".to_string(),
        ArchivedValue::String(proto.to_string()),
    );
    dict.insert(
        "clientOrientationKey".to_string(),
        ArchivedValue::Int(if w > h { 1 } else { 0 }),
    );
    dict.insert("screenWidth".to_string(), ArchivedValue::Int(w as i64));
    dict.insert("screenHeight".to_string(), ArchivedValue::Int(h as i64));
    dict.insert("supportsCursorPosition".to_string(), ArchivedValue::Bool(true));
    MessagePacket::new_send("Handshake", ArchivedValue::Dict(dict)).encode()
}

fn build_touch_event(phase: i64, x: f64, y: f64) -> Result<Vec<u8>> {
    let mut tf = BTreeMap::new();
    tf.insert("_phase".to_string(), ArchivedValue::Int(phase));
    tf.insert("_tapCount".to_string(), ArchivedValue::Int(1));
    tf.insert("_location.x".to_string(), ArchivedValue::Real(x));
    tf.insert("_location.y".to_string(), ArchivedValue::Real(y));
    let touch = ArchivedValue::Object {
        class_name: "MSMTouch".to_string(),
        classes: vec!["MSMTouch".to_string(), "NSObject".to_string()],
        fields: tf,
    };
    let mut ef = BTreeMap::new();
    ef.insert("_subtype".to_string(), ArchivedValue::Int(0));
    ef.insert("_allTouches".to_string(), ArchivedValue::Set(vec![touch]));
    let ev = ArchivedValue::Object {
        class_name: "MSMTouchEvent".to_string(),
        classes: vec![
            "MSMTouchEvent".to_string(),
            "MSMEvent".to_string(),
            "NSObject".to_string(),
        ],
        fields: ef,
    };
    archive(&ev)
}

fn build_resolution_change(w: u32, h: u32) -> Result<Vec<u8>> {
    let mut d = BTreeMap::new();
    d.insert("screenWidth".to_string(), ArchivedValue::Int(w as i64));
    d.insert("screenHeight".to_string(), ArchivedValue::Int(h as i64));
    MessagePacket::new_send("ResolutionChange", ArchivedValue::Dict(d)).encode()
}

fn build_edge_gesture_events(
    slot: SimEdgeSlot,
    w: u32,
    h: u32,
) -> Result<Vec<Vec<u8>>> {
    let fw = (w.max(320)) as f64;
    let fh = (h.max(240)) as f64;
    let (start_x, end_x, y) = match slot {
        SimEdgeSlot::Lt => (fw * 0.02, fw * 0.30, fh * 0.25),
        SimEdgeSlot::Lb => (fw * 0.02, fw * 0.30, fh * 0.75),
        SimEdgeSlot::Rt => (fw * 0.98, fw * 0.70, fh * 0.25),
        SimEdgeSlot::Rb => (fw * 0.98, fw * 0.70, fh * 0.75),
    };
    let mut seq = Vec::with_capacity(6);
    seq.push(build_touch_event(0, start_x, y)?);
    for step in 1..=4 {
        let t = step as f64 / 4.0;
        let x = start_x + (end_x - start_x) * t;
        seq.push(build_touch_event(1, x, y)?);
    }
    seq.push(build_touch_event(3, end_x, y)?);
    Ok(seq)
}

// ---------------------------------------------------------------------------
// Mode 1: iPad Wi-Fi & USB PeerTalk Simulator
// ---------------------------------------------------------------------------

fn run_ipad_client(
    idx: usize,
    args: &IpadArgs,
    stop: Arc<AtomicBool>,
) -> Result<ClientSummary> {
    if args.transport == IpadTransport::Usb {
        return run_usb_peertalk_client(idx, args, stop);
    }
    let net_cfg = args.common.resolve_net();
    let (init_w, init_h) = args.common.resolve_initial_res()?;
    let cycle_res = args.common.resolve_cycle_res()?;
    let pause_cycle = args
        .pause_cycle
        .as_deref()
        .map(parse_cycle_pair)
        .transpose()?;

    let mut shaper = WeakNetShaper::new(net_cfg, args.common.seed.wrapping_add((idx as u64 + 1) * 7919));
    let mut verifier = if args.common.verify_decode {
        Some(MediaPipeSink::spawn_verifier(&args.common.ffmpeg_path, "h264")?)
    } else {
        None
    };
    let mut preview = if args.common.preview && idx == 0 {
        Some(MediaPipeSink::spawn_preview(
            &args.common.ffplay_path,
            "h264",
            "idis client_sim [iPad]",
        )?)
    } else {
        None
    };

    let uid = if args.common.clients > 1 {
        format!("{}-{}", args.uid, idx + 1)
    } else {
        args.uid.clone()
    };
    let base_name = args
        .name
        .as_deref()
        .unwrap_or_else(|| args.common.preset.display_name());
    let dev_name = if args.common.clients > 1 {
        format!("{base_name} #{}", idx + 1)
    } else {
        base_name.to_string()
    };

    let started = Instant::now();
    let deadline = if args.common.duration > 0 {
        Some(started + Duration::from_secs(args.common.duration))
    } else {
        None
    };

    let mut summary = ClientSummary {
        client_index: idx,
        mode: "ipad".to_string(),
        ..Default::default()
    };
    let mut resolutions: BTreeSet<String> = BTreeSet::new();
    let mut cur_w = init_w;
    let mut cur_h = init_h;
    let mut cur_orient: i64 = if cur_w > cur_h { 1 } else { 0 };
    let mut cycle_idx = 0usize;
    let mut ping_rtt_sum_ms = 0.0f64;
    let mut frame_gaps_ms: Vec<u64> = Vec::new();
    let mut last_log = Instant::now();
    let mut win_frames = 0u64;
    let mut win_bytes = 0u64;

    while !stop.load(Ordering::Acquire) {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let mut tel = match connect_tcp(&args.host, args.port, Duration::from_secs(5)) {
            Ok(s) => s,
            Err(e) => {
                if summary.frames_received == 0 && summary.reconnects == 0 {
                    return Err(e);
                }
                summary.integrity_errors.push(format!("telemetry reconnect failed: {e}"));
                sleep_interruptible(Duration::from_millis(500), &stop);
                continue;
            }
        };
        tel.set_read_timeout(Some(Duration::from_secs(5)))?;
        tel.set_write_timeout(Some(Duration::from_secs(5)))?;

        let hs = build_ipad_handshake(&uid, &dev_name, &args.ios_version, cur_w, cur_h, args.proto)?;
        write_canal_block(&mut tel, &hs)?;

        // Read AccessConfirmed + VideoServiceAccessibleOnPort
        let mut data_port_opt: Option<u16> = None;
        let hs_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < hs_deadline && data_port_opt.is_none() {
            let Some(block) = read_canal_block(&mut tel)? else {
                bail!("telemetry closed during handshake");
            };
            let pkt = MessagePacket::decode(&block)?;
            match pkt.name_method.as_str() {
                "AccessConfirmed" => {
                    let allowed = pkt
                        .param
                        .as_dict()
                        .and_then(|d| d.get("isAccess"))
                        .and_then(ArchivedValue::as_bool)
                        .unwrap_or(false);
                    if !allowed {
                        bail!("host declined iPad access (check approval / trust list / --no-confirm)");
                    }
                }
                "VideoServiceAccessibleOnPort" => {
                    data_port_opt = pkt.param.as_u64().map(|p| p as u16);
                }
                _ => {}
            }
        }
        let data_port = data_port_opt.ok_or_else(|| anyhow!("did not receive VideoServiceAccessibleOnPort"))?;
        let mut data = connect_tcp(&args.host, data_port, Duration::from_secs(5))?;
        data.set_read_timeout(Some(Duration::from_millis(250)))?;
        data.set_write_timeout(Some(Duration::from_secs(5)))?;
        tel.set_read_timeout(Some(Duration::from_millis(50)))?;

        eprintln!(
            "[ipad #{idx}] connected to {}:{} (data={data_port}, init={}x{}, proto=v{}, net={:?})",
            args.host, args.port, cur_w, cur_h, args.proto, args.common.net_profile
        );

        let conn_started = Instant::now();
        let mut last_rotate = Instant::now();
        let mut last_ping = Instant::now();
        let mut last_touch = Instant::now();
        let mut last_edge_gesture = Instant::now();
        let mut last_frame_at: Option<Instant> = None;
        let mut expect_idr = true;
        let mut paused = false;
        let mut pause_state_since = Instant::now();
        let mut last_dim: Option<(u32, u32)> = None;

        while !stop.load(Ordering::Acquire) {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    break;
                }
            }
            if args.common.reconnect_every > 0
                && conn_started.elapsed() >= Duration::from_secs(args.common.reconnect_every)
            {
                summary.reconnects += 1;
                eprintln!("[ipad #{idx}] simulating reconnect #{}", summary.reconnects);
                break;
            }

            // Pause / resume cycle
            if let Some((active_d, pause_d)) = pause_cycle {
                let target_d = if paused { pause_d } else { active_d };
                if pause_state_since.elapsed() >= target_d {
                    paused = !paused;
                    pause_state_since = Instant::now();
                    let method = if paused { "StopStream" } else { "StartStream" };
                    let pkt = MessagePacket::new_send(method, ArchivedValue::Null).encode()?;
                    let _ = write_canal_block(&mut tel, &pkt);
                    if !paused {
                        expect_idr = true;
                    }
                    eprintln!("[ipad #{idx}] sent {method}");
                }
            }

            // Rotation / multi-resolution cycle
            if args.common.rotate_every > 0
                && last_rotate.elapsed() >= Duration::from_secs(args.common.rotate_every)
            {
                last_rotate = Instant::now();
                summary.rotations_sent += 1;
                if !cycle_res.is_empty() {
                    cycle_idx = (cycle_idx + 1) % cycle_res.len();
                    let (nw, nh) = cycle_res[cycle_idx];
                    cur_w = nw;
                    cur_h = nh;
                    cur_orient = if cur_w > cur_h { 1 } else { 0 };
                    let pkt = build_resolution_change(cur_w, cur_h)?;
                    let _ = write_canal_block(&mut tel, &pkt);
                    eprintln!("[ipad #{idx}] sent ResolutionChange -> {cur_w}x{cur_h}");
                } else {
                    std::mem::swap(&mut cur_w, &mut cur_h);
                    cur_orient = if cur_orient == 1 { 0 } else { 1 };
                    let pkt = MessagePacket::new_send("OrientationChange", ArchivedValue::Int(cur_orient))
                        .encode()?;
                    let _ = write_canal_block(&mut tel, &pkt);
                    eprintln!(
                        "[ipad #{idx}] sent OrientationChange -> {} ({cur_w}x{cur_h})",
                        if cur_orient == 1 { "landscape" } else { "portrait" }
                    );
                }
            }

            // Periodic Ping RTT
            if args.ping_every > 0 && last_ping.elapsed() >= Duration::from_secs(args.ping_every) {
                last_ping = Instant::now();
                let ping_t0 = Instant::now();
                if let Ok(ping_bytes) = MessagePacket::new_request("Ping", ArchivedValue::Null, 5.0).encode() {
                    if write_canal_block(&mut tel, &ping_bytes).is_ok() {
                        // Drain telemetry responses briefly for Ping reply
                        let pong_dl = Instant::now() + Duration::from_millis(400);
                        while Instant::now() < pong_dl {
                            match read_canal_block(&mut tel) {
                                Ok(Some(b)) => {
                                    if let Ok(p) = MessagePacket::decode(&b) {
                                        if p.msg_type == MessageType::Response && p.name_method == "Ping" {
                                            summary.pings_ok += 1;
                                            ping_rtt_sum_ms += ping_t0.elapsed().as_secs_f64() * 1000.0;
                                            break;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                    }
                }
            }

            // Periodic synthetic touch input
            if args.send_touch_every > 0
                && last_touch.elapsed() >= Duration::from_secs(args.send_touch_every)
            {
                last_touch = Instant::now();
                let x = (cur_w as f64) * 0.5;
                let y = (cur_h as f64) * 0.5;
                if let Ok(down) = build_touch_event(0, x, y) {
                    let _ = write_canal_block(&mut data, &down);
                }
                if let Ok(up) = build_touch_event(3, x, y) {
                    let _ = write_canal_block(&mut data, &up);
                }
            }

            // Periodic authentic 4-corner iPad edge-swipe gesture
            if args.edge_gesture_every > 0
                && last_edge_gesture.elapsed() >= Duration::from_secs(args.edge_gesture_every)
            {
                last_edge_gesture = Instant::now();
                let (gw, gh) = last_dim.unwrap_or((cur_w, cur_h));
                if let Ok(events) = build_edge_gesture_events(args.edge_gesture_slot, gw, gh) {
                    for ev in events {
                        let _ = write_canal_block(&mut data, &ev);
                        sleep_interruptible(Duration::from_millis(12), &stop);
                    }
                    summary.edge_gestures_sent += 1;
                    eprintln!(
                        "[ipad #{idx}] sent edge gesture {:?} on {gw}x{gh}",
                        args.edge_gesture_slot
                    );
                }
            }

            // Read next video frame on data channel
            match read_canal_block(&mut data) {
                Ok(Some(frame)) => {
                    shaper.pace_receive(frame.len(), &stop);
                    let now = Instant::now();
                    if paused && pause_state_since.elapsed() > Duration::from_millis(500) {
                        summary.leaked_paused_frames += 1;
                    }
                    if let Some(prev) = last_frame_at {
                        let gap_ms = now.duration_since(prev).as_millis() as u64;
                        if !paused {
                            summary.max_frame_gap_ms = summary.max_frame_gap_ms.max(gap_ms);
                            frame_gaps_ms.push(gap_ms);
                        }
                    }
                    last_frame_at = Some(now);

                    let Some(hdr) = parse_video_header(&frame) else {
                        summary.integrity_errors.push(format!(
                            "unparseable video header (len={})",
                            frame.len()
                        ));
                        continue;
                    };
                    if hdr.compression != COMPRESSION_H264 {
                        summary.integrity_errors.push(format!(
                            "unexpected compression {} (expected H.264=11)",
                            hdr.compression
                        ));
                    }
                    let expected_hdr_len = if args.proto >= 5 { 17 } else { 13 };
                    if hdr.header_len != expected_hdr_len {
                        summary.integrity_errors.push(format!(
                            "header_len mismatch: got {}, expected {expected_hdr_len} for proto v{}",
                            hdr.header_len, args.proto
                        ));
                    }
                    let payload = &frame[hdr.payload_offset..];
                    let is_idr = is_self_contained_idr(payload);
                    if last_dim.is_some() && last_dim != Some((hdr.width, hdr.height)) {
                        // A resolution change should arrive on an IDR keyframe
                        if !is_idr {
                            summary.integrity_errors.push(format!(
                                "resolution switched {:?} -> {}x{} on non-IDR frame",
                                last_dim, hdr.width, hdr.height
                            ));
                        }
                    }
                    if expect_idr && !is_idr {
                        summary.integrity_errors.push(format!(
                            "expected IDR keyframe at stream start/resume, got non-IDR ({}B)",
                            payload.len()
                        ));
                    }
                    expect_idr = false;
                    last_dim = Some((hdr.width, hdr.height));
                    resolutions.insert(format!("{}x{}", hdr.width, hdr.height));

                    summary.frames_received += 1;
                    if is_idr {
                        summary.keyframes_received += 1;
                    }
                    summary.bytes_received += payload.len() as u64;
                    win_frames += 1;
                    win_bytes += payload.len() as u64;

                    if let Some(ref mut v) = verifier {
                        v.write_bytes(payload);
                    }
                    if let Some(ref mut p) = preview {
                        p.write_bytes(payload);
                    }

                    // Simulated weak-network + hardware-decoder ACK delay & optional ACK drop
                    if !shaper.should_drop_ack() {
                        let ack_delay =
                            shaper.compute_delay() + Duration::from_millis(args.decode_delay_ms);
                        if !ack_delay.is_zero() {
                            sleep_interruptible(ack_delay, &stop);
                        }
                        if let Ok(fr) =
                            MessagePacket::new_send("FrameReceived", ArchivedValue::Null).encode()
                        {
                            let _ = write_canal_block(&mut tel, &fr);
                        }
                        if let Ok(pr) =
                            MessagePacket::new_send("PictureRendered", ArchivedValue::Null).encode()
                        {
                            let _ = write_canal_block(&mut tel, &pr);
                        }
                    }
                }
                Ok(None) => {
                    eprintln!("[ipad #{idx}] data channel closed by host");
                    break;
                }
                Err(e) => {
                    let is_timeout = e
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| {
                            matches!(
                                ioe.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            )
                        });
                    if !is_timeout {
                        eprintln!("[ipad #{idx}] data channel read ended: {e}");
                        break;
                    }
                }
            }

            if last_log.elapsed() >= Duration::from_secs(2) {
                let dt = last_log.elapsed().as_secs_f64().max(0.001);
                let fps = win_frames as f64 / dt;
                let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                eprintln!(
                    "[ipad #{idx}] live: {:.1} fps | {:.2} Mbps | total={} (idr={}) | dim={:?} | stalls={} | err={}",
                    fps,
                    mbps,
                    summary.frames_received,
                    summary.keyframes_received,
                    last_dim.unwrap_or((0, 0)),
                    shaper.stalls_injected,
                    summary.integrity_errors.len()
                );
                last_log = Instant::now();
                win_frames = 0;
                win_bytes = 0;
            }
        }
    }

    if let Some(v) = verifier {
        summary.decode_errors = v.finish();
    }
    if let Some(p) = preview {
        let _ = p.finish();
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    summary.elapsed_secs = (elapsed * 100.0).round() / 100.0;
    summary.avg_fps = (summary.frames_received as f64 / elapsed * 10.0).round() / 10.0;
    summary.avg_mbps =
        ((summary.bytes_received as f64 * 8.0) / (elapsed * 1_000_000.0) * 100.0).round() / 100.0;
    summary.resolutions_seen = resolutions.into_iter().collect();
    summary.stalls_injected = shaper.stalls_injected;
    summary.dropped_acks = shaper.dropped_acks;
    if summary.leaked_paused_frames > 0 {
        summary.integrity_errors.push(format!(
            "{} frame(s) leaked after StopStream pause grace",
            summary.leaked_paused_frames
        ));
    }
    finalize_gap_percentiles(&mut summary, &mut frame_gaps_ms);
    if summary.pings_ok > 0 {
        summary.avg_ping_rtt_ms =
            (ping_rtt_sum_ms / summary.pings_ok as f64 * 10.0).round() / 10.0;
    }
    Ok(summary)
}

fn run_usb_peertalk_client(
    idx: usize,
    args: &IpadArgs,
    stop: Arc<AtomicBool>,
) -> Result<ClientSummary> {
    let net_cfg = args.common.resolve_net();
    let (mut cur_w, mut cur_h) = args.common.resolve_initial_res()?;
    let cycle_res = args.common.resolve_cycle_res()?;
    let pause_cycle = args
        .pause_cycle
        .as_deref()
        .map(parse_cycle_pair)
        .transpose()?;

    let mut shaper = WeakNetShaper::new(net_cfg, args.common.seed.wrapping_add((idx as u64 + 1) * 8191));
    let mut verifier = if args.common.verify_decode {
        Some(MediaPipeSink::spawn_verifier(&args.common.ffmpeg_path, "h264")?)
    } else {
        None
    };
    let mut preview = if args.common.preview && idx == 0 {
        Some(MediaPipeSink::spawn_preview(
            &args.common.ffplay_path,
            "h264",
            "idis client_sim [USB PeerTalk]",
        )?)
    } else {
        None
    };

    let started = Instant::now();
    let deadline = if args.common.duration > 0 {
        Some(started + Duration::from_secs(args.common.duration))
    } else {
        None
    };

    let mut summary = ClientSummary {
        client_index: idx,
        mode: "usb".to_string(),
        ..Default::default()
    };
    let mut resolutions: BTreeSet<String> = BTreeSet::new();
    let mut cycle_idx = 0usize;
    let mut cur_orient: i64 = if cur_w > cur_h { 1 } else { 0 };
    let mut ping_rtt_sum_ms = 0.0f64;
    let mut frame_gaps_ms: Vec<u64> = Vec::new();
    let mut last_log = Instant::now();
    let mut win_frames = 0u64;
    let mut win_bytes = 0u64;

    let base_name = args
        .name
        .clone()
        .unwrap_or_else(|| format!("{} (USB)", args.common.preset.display_name()));
    let dev_name = if args.common.clients > 1 {
        format!("{base_name} #{}", idx + 1)
    } else {
        base_name
    };
    let dev_uid = if args.common.clients > 1 {
        format!("{}-usb-{}", args.uid, idx + 1)
    } else {
        format!("{}-usb", args.uid)
    };

    while !stop.load(Ordering::Acquire) {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let mut sock = connect_tcp(&args.host, args.port, Duration::from_secs(5))?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        sock.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut tag_seq = 1u32;

        let hs = build_ipad_handshake(
            &dev_uid,
            &dev_name,
            &args.ios_version,
            cur_w,
            cur_h,
            args.proto,
        )?;
        write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &hs)?;
        tag_seq += 1;

        let mut confirmed = false;
        let hs_deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < hs_deadline && !stop.load(Ordering::Acquire) {
            let Some(ptf) = read_pt_frame(&mut sock)? else {
                bail!("USB PeerTalk closed before AccessConfirmed");
            };
            if ptf.frame_type == PT_FRAME_TYPE_TELEMETRY {
                if let Ok(pkt) = MessagePacket::decode(&ptf.payload) {
                    match (pkt.msg_type, pkt.name_method.as_str()) {
                        (MessageType::Send, "AccessConfirmed") => {
                            confirmed = true;
                            break;
                        }
                        (MessageType::Send, "AccessDenied") => {
                            bail!("host denied USB PeerTalk access for {dev_name}");
                        }
                        _ => {}
                    }
                }
            }
        }
        if !confirmed {
            bail!("timed out waiting for USB PeerTalk AccessConfirmed");
        }

        let ping_start =
            MessagePacket::new_request("Ping", ArchivedValue::String("START".to_string()), 5.0)
                .encode()?;
        write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &ping_start)?;
        tag_seq += 1;
        sock.set_read_timeout(Some(Duration::from_millis(250)))?;

        eprintln!(
            "[usb #{idx}] PeerTalk connected to {}:{} ({cur_w}x{cur_h}, v{}, decode_delay={}ms, net={:?})",
            args.host, args.port, args.proto, args.decode_delay_ms, args.common.net_profile
        );

        let conn_started = Instant::now();
        let mut last_rotate = Instant::now();
        let mut last_ping = Instant::now();
        let mut pending_ping_at: Option<Instant> = None;
        let mut last_touch = Instant::now();
        let mut last_edge_gesture = Instant::now();
        let mut last_frame_at: Option<Instant> = None;
        let mut last_dim: Option<(u32, u32)> = None;
        let mut expect_idr = true;
        let mut paused = false;
        let mut pause_state_since = Instant::now();

        while !stop.load(Ordering::Acquire) {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    break;
                }
            }
            if args.common.reconnect_every > 0
                && conn_started.elapsed() >= Duration::from_secs(args.common.reconnect_every)
            {
                summary.reconnects += 1;
                break;
            }

            if let Some((act_d, pause_d)) = pause_cycle {
                let target_d = if paused { pause_d } else { act_d };
                if pause_state_since.elapsed() >= target_d {
                    paused = !paused;
                    pause_state_since = Instant::now();
                    let method = if paused { "StopStream" } else { "StartStream" };
                    let pkt = MessagePacket::new_send(method, ArchivedValue::Null).encode()?;
                    let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &pkt);
                    tag_seq += 1;
                    if !paused {
                        expect_idr = true;
                    }
                }
            }

            if args.common.rotate_every > 0
                && last_rotate.elapsed() >= Duration::from_secs(args.common.rotate_every)
            {
                last_rotate = Instant::now();
                summary.rotations_sent += 1;
                if !cycle_res.is_empty() {
                    cycle_idx = (cycle_idx + 1) % cycle_res.len();
                    let (nw, nh) = cycle_res[cycle_idx];
                    cur_w = nw;
                    cur_h = nh;
                    cur_orient = if cur_w > cur_h { 1 } else { 0 };
                    let pkt = build_resolution_change(cur_w, cur_h)?;
                    let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &pkt);
                    tag_seq += 1;
                } else {
                    std::mem::swap(&mut cur_w, &mut cur_h);
                    cur_orient = if cur_orient == 1 { 0 } else { 1 };
                    let pkt = MessagePacket::new_send("OrientationChange", ArchivedValue::Int(cur_orient))
                        .encode()?;
                    let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &pkt);
                    tag_seq += 1;
                }
            }

            if args.ping_every > 0
                && pending_ping_at.is_none()
                && last_ping.elapsed() >= Duration::from_secs(args.ping_every)
            {
                last_ping = Instant::now();
                if let Ok(ping_bytes) =
                    MessagePacket::new_request("Ping", ArchivedValue::Null, 5.0).encode()
                {
                    if write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &ping_bytes)
                        .is_ok()
                    {
                        tag_seq += 1;
                        pending_ping_at = Some(Instant::now());
                    }
                }
            }

            if args.send_touch_every > 0
                && last_touch.elapsed() >= Duration::from_secs(args.send_touch_every)
            {
                last_touch = Instant::now();
                let x = (cur_w as f64) * 0.5;
                let y = (cur_h as f64) * 0.5;
                if let Ok(down) = build_touch_event(0, x, y) {
                    let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_DATA, tag_seq, &down);
                    tag_seq += 1;
                }
                if let Ok(up) = build_touch_event(3, x, y) {
                    let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_DATA, tag_seq, &up);
                    tag_seq += 1;
                }
            }

            if args.edge_gesture_every > 0
                && last_edge_gesture.elapsed() >= Duration::from_secs(args.edge_gesture_every)
            {
                last_edge_gesture = Instant::now();
                let (gw, gh) = last_dim.unwrap_or((cur_w, cur_h));
                if let Ok(events) = build_edge_gesture_events(args.edge_gesture_slot, gw, gh) {
                    for ev in events {
                        let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_DATA, tag_seq, &ev);
                        tag_seq += 1;
                        sleep_interruptible(Duration::from_millis(12), &stop);
                    }
                    summary.edge_gestures_sent += 1;
                }
            }

            match read_pt_frame(&mut sock) {
                Ok(Some(ptf)) if ptf.frame_type == PT_FRAME_TYPE_TELEMETRY => {
                    if let Ok(p) = MessagePacket::decode(&ptf.payload) {
                        if p.msg_type == MessageType::Response && p.name_method == "Ping" {
                            if let Some(t0) = pending_ping_at.take() {
                                summary.pings_ok += 1;
                                ping_rtt_sum_ms += t0.elapsed().as_secs_f64() * 1000.0;
                            }
                        }
                    }
                }
                Ok(Some(ptf)) if ptf.frame_type == PT_FRAME_TYPE_DATA => {
                    let frame = ptf.payload;
                    shaper.pace_receive(frame.len(), &stop);
                    let now = Instant::now();
                    if paused && pause_state_since.elapsed() > Duration::from_millis(500) {
                        summary.leaked_paused_frames += 1;
                    }
                    if let Some(prev) = last_frame_at {
                        let gap_ms = now.duration_since(prev).as_millis() as u64;
                        if !paused {
                            summary.max_frame_gap_ms = summary.max_frame_gap_ms.max(gap_ms);
                            frame_gaps_ms.push(gap_ms);
                        }
                    }
                    last_frame_at = Some(now);

                    let Some(hdr) = parse_video_header(&frame) else {
                        summary.integrity_errors.push(format!(
                            "unparseable USB PeerTalk video header (len={})",
                            frame.len()
                        ));
                        continue;
                    };
                    if hdr.compression != COMPRESSION_H264 {
                        summary.integrity_errors.push(format!(
                            "unexpected compression {} (expected H.264=11)",
                            hdr.compression
                        ));
                    }
                    let expected_hdr_len = if args.proto >= 5 { 17 } else { 13 };
                    if hdr.header_len != expected_hdr_len {
                        summary.integrity_errors.push(format!(
                            "header_len mismatch: got {}, expected {expected_hdr_len} for proto v{}",
                            hdr.header_len, args.proto
                        ));
                    }
                    let payload = &frame[hdr.payload_offset..];
                    let is_idr = is_self_contained_idr(payload);
                    if last_dim.is_some() && last_dim != Some((hdr.width, hdr.height)) && !is_idr {
                        summary.integrity_errors.push(format!(
                            "USB resolution switched {:?} -> {}x{} on non-IDR frame",
                            last_dim, hdr.width, hdr.height
                        ));
                    }
                    if expect_idr && !is_idr {
                        summary.integrity_errors.push(format!(
                            "expected USB IDR keyframe at start/resume, got non-IDR ({}B)",
                            payload.len()
                        ));
                    }
                    expect_idr = false;
                    last_dim = Some((hdr.width, hdr.height));
                    resolutions.insert(format!("{}x{}", hdr.width, hdr.height));

                    summary.frames_received += 1;
                    if is_idr {
                        summary.keyframes_received += 1;
                    }
                    summary.bytes_received += payload.len() as u64;
                    win_frames += 1;
                    win_bytes += payload.len() as u64;

                    if let Some(ref mut v) = verifier {
                        v.write_bytes(payload);
                    }
                    if let Some(ref mut p) = preview {
                        p.write_bytes(payload);
                    }

                    if !shaper.should_drop_ack() {
                        let ack_delay =
                            shaper.compute_delay() + Duration::from_millis(args.decode_delay_ms);
                        if !ack_delay.is_zero() {
                            sleep_interruptible(ack_delay, &stop);
                        }
                        if let Ok(fr) =
                            MessagePacket::new_send("FrameReceived", ArchivedValue::Null).encode()
                        {
                            let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &fr);
                            tag_seq += 1;
                        }
                        if let Ok(pr) =
                            MessagePacket::new_send("PictureRendered", ArchivedValue::Null).encode()
                        {
                            let _ = write_pt_frame(&mut sock, PT_FRAME_TYPE_TELEMETRY, tag_seq, &pr);
                            tag_seq += 1;
                        }
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    let is_timeout = e
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| {
                            matches!(
                                ioe.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            )
                        });
                    if !is_timeout {
                        eprintln!("[usb #{idx}] PeerTalk read ended: {e}");
                        break;
                    }
                }
            }

            if last_log.elapsed() >= Duration::from_secs(2) {
                let dt = last_log.elapsed().as_secs_f64().max(0.001);
                let fps = win_frames as f64 / dt;
                let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                eprintln!(
                    "[usb #{idx}] live: {:.1} fps | {:.2} Mbps | total={} (idr={}) | dim={:?} | gestures={} | err={}",
                    fps,
                    mbps,
                    summary.frames_received,
                    summary.keyframes_received,
                    last_dim.unwrap_or((0, 0)),
                    summary.edge_gestures_sent,
                    summary.integrity_errors.len()
                );
                last_log = Instant::now();
                win_frames = 0;
                win_bytes = 0;
            }
        }
    }

    if let Some(v) = verifier {
        summary.decode_errors = v.finish();
    }
    if let Some(p) = preview {
        let _ = p.finish();
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    summary.elapsed_secs = (elapsed * 100.0).round() / 100.0;
    summary.avg_fps = (summary.frames_received as f64 / elapsed * 10.0).round() / 10.0;
    summary.avg_mbps =
        ((summary.bytes_received as f64 * 8.0) / (elapsed * 1_000_000.0) * 100.0).round() / 100.0;
    summary.resolutions_seen = resolutions.into_iter().collect();
    summary.stalls_injected = shaper.stalls_injected;
    summary.dropped_acks = shaper.dropped_acks;
    if summary.leaked_paused_frames > 0 {
        summary.integrity_errors.push(format!(
            "{} USB frame(s) leaked after StopStream pause grace",
            summary.leaked_paused_frames
        ));
    }
    finalize_gap_percentiles(&mut summary, &mut frame_gaps_ms);
    if summary.pings_ok > 0 {
        summary.avg_ping_rtt_ms =
            (ping_rtt_sum_ms / summary.pings_ok as f64 * 10.0).round() / 10.0;
    }
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Authenticated Admin API Client, Diagnostics & Prometheus Metrics Assertions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AdminClient {
    url: ParsedHttpUrl,
    tls: TlsArgs,
    cookies: BTreeMap<String, String>,
}

impl AdminClient {
    fn admin_challenge_login(
        url: &ParsedHttpUrl,
        tls: &TlsArgs,
        tok: &str,
        cookies: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let ch_body = serde_json::json!({});
        let ch_resp = http_request(
            url,
            tls,
            "POST",
            "/api/admin/login/challenge",
            cookies,
            Some(&ch_body),
            Duration::from_secs(5),
        )?;
        if ch_resp.status != 200 {
            bail!(
                "Admin login challenge at {}/api/admin/login/challenge failed: HTTP {} ({})",
                url.origin,
                ch_resp.status,
                String::from_utf8_lossy(&ch_resp.body).trim()
            );
        }
        let ch_json: serde_json::Value = serde_json::from_slice(&ch_resp.body)
            .context("parse /api/admin/login/challenge JSON")?;
        let nonce = ch_json
            .get("nonce")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing challenge nonce"))?;
        let salt = ch_json
            .get("salt")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing challenge salt"))?;
        let iterations = ch_json
            .get("iterations")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| anyhow!("missing or invalid challenge iterations"))?;
        let proof = idis::util::compute_login_proof(tok, salt, nonce, iterations);
        let body = serde_json::json!({ "nonce": nonce, "proof": proof });
        let resp = http_request(
            url,
            tls,
            "POST",
            "/api/admin/login",
            cookies,
            Some(&body),
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin login at {}/api/admin/login failed: HTTP {} ({})",
                url.origin,
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        absorb_cookies(cookies, &resp.set_cookies);
        Ok(())
    }

    fn connect(raw_url: &str, admin_token: Option<&str>, tls: TlsArgs) -> Result<Self> {
        let url = parse_http_url(raw_url)?;
        let mut cookies = BTreeMap::new();
        if let Some(tok) = admin_token.map(str::trim).filter(|s| !s.is_empty()) {
            Self::admin_challenge_login(&url, &tls, tok, &mut cookies)?;
        }
        Ok(Self { url, tls, cookies })
    }

    fn state(&self) -> Result<serde_json::Value> {
        let resp = http_request(
            &self.url,
            &self.tls,
            "GET",
            "/api/admin/state",
            &self.cookies,
            None,
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin GET /api/admin/state returned HTTP {} (pass --admin-token if protected)",
                resp.status
            );
        }
        Ok(serde_json::from_slice(&resp.body)?)
    }

    fn discover_viewer_url(&self) -> Result<String> {
        let val = self.state()?;
        let scheme = if self.url.is_tls { "https" } else { "http" };
        if let Some(port) = val
            .pointer("/connection/web_viewer_port")
            .and_then(|v| v.as_u64())
        {
            return Ok(format!("{scheme}://{}:{port}", self.url.host));
        }
        if let Some(first_url) = val
            .pointer("/connection/web_viewer_urls/0")
            .and_then(|v| v.as_str())
        {
            if let Some(stripped) = first_url.strip_suffix("/view") {
                return Ok(stripped.to_string());
            }
            return Ok(first_url.to_string());
        }
        bail!("Web Viewer port is not currently listening (enable Web viewing / set passcode in Admin Console first)")
    }

    fn set_web_resolution(&self, w: u32, h: u32) -> Result<()> {
        let body = serde_json::json!({
            "web_width": w,
            "web_height": h,
        });
        let resp = http_request(
            &self.url,
            &self.tls,
            "POST",
            "/api/admin/settings",
            &self.cookies,
            Some(&body),
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin POST /api/admin/settings ({w}x{h}) failed with HTTP {}",
                resp.status
            );
        }
        Ok(())
    }

    fn find_latest_viewer_id(&self) -> Result<Option<u64>> {
        let val = self.state()?;
        let id = val
            .get("web_viewers")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.last())
            .and_then(|item| item.get("id"))
            .and_then(|x| x.as_u64());
        Ok(id)
    }

    fn grant_viewer_control(&self, viewer_id: u64, grant: bool) -> Result<()> {
        let body = serde_json::json!({ "id": viewer_id, "grant": grant });
        let resp = http_request(
            &self.url,
            &self.tls,
            "POST",
            "/api/admin/viewers/control",
            &self.cookies,
            Some(&body),
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin POST /api/admin/viewers/control (id={viewer_id}, grant={grant}) failed: HTTP {} ({})",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        Ok(())
    }

    fn set_viewer_screen(&self, viewer_id: u64, screen_id: Option<&str>) -> Result<()> {
        let body = serde_json::json!({ "id": viewer_id, "screen_id": screen_id });
        let resp = http_request(
            &self.url,
            &self.tls,
            "POST",
            "/api/admin/viewers/screen",
            &self.cookies,
            Some(&body),
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin POST /api/admin/viewers/screen (id={viewer_id}, screen={screen_id:?}) failed: HTTP {} ({})",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        Ok(())
    }

    fn analyze_diagnostics(&self, symptom: &str) -> Result<serde_json::Value> {
        let body = serde_json::json!({ "symptom": symptom });
        let resp = http_request(
            &self.url,
            &self.tls,
            "POST",
            "/api/admin/diagnostics/analyze",
            &self.cookies,
            Some(&body),
            Duration::from_secs(10),
        )?;
        if resp.status != 200 {
            bail!(
                "Admin POST /api/admin/diagnostics/analyze failed: HTTP {} ({})",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            );
        }
        Ok(serde_json::from_slice(&resp.body)?)
    }

    fn fetch_metrics(&self) -> Result<String> {
        let resp = http_request(
            &self.url,
            &self.tls,
            "GET",
            "/metrics",
            &self.cookies,
            None,
            Duration::from_secs(5),
        )?;
        if resp.status != 200 {
            bail!("Admin GET /metrics failed: HTTP {}", resp.status);
        }
        Ok(String::from_utf8_lossy(&resp.body).into_owned())
    }
}

fn parse_csv_list(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// Sum all Prometheus metric samples matching `metric_name` (and optionally a label substring
/// such as `outcome="invalid_token"`). Supports both bare `metric value` and labeled
/// `metric{k="v"} value` lines.
fn parse_prometheus_metric_sum_filtered(
    body: &str,
    metric_name: &str,
    label_contains: Option<&str>,
) -> Option<f64> {
    let mut found = false;
    let mut sum = 0.0f64;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix(metric_name) else {
            continue;
        };
        if !(rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('{')) {
            continue;
        }
        if let Some(needle) = label_contains {
            if !rest.contains(needle) {
                continue;
            }
        }
        if let Some(val_str) = trimmed.split_whitespace().last() {
            if let Ok(v) = val_str.parse::<f64>() {
                sum += v;
                found = true;
            }
        }
    }
    if found { Some(sum) } else { None }
}

fn parse_prometheus_metric_sum(body: &str, metric_name: &str) -> Option<f64> {
    parse_prometheus_metric_sum_filtered(body, metric_name, None)
}

fn evaluate_diagnostics_check(
    report: &serde_json::Value,
    verify: &VerificationArgs,
) -> DiagnosticsCheckReport {
    let overall_status = report
        .get("overall_status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let root_causes: Vec<String> = report
        .get("root_causes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.get("id").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let tuning_categories: Vec<String> = report
        .get("recommended_tuning")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.get("category").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut assertion_errors = Vec::new();
    for forbidden in parse_csv_list(verify.forbid_tuning.as_deref()) {
        if tuning_categories.iter().any(|c| c == &forbidden) {
            assertion_errors.push(format!(
                "forbidden tuning category {forbidden:?} appeared in diagnostics (got {:?})",
                tuning_categories
            ));
        }
    }
    for expected in parse_csv_list(verify.expect_tuning.as_deref()) {
        if !tuning_categories.iter().any(|c| c == &expected) {
            assertion_errors.push(format!(
                "expected tuning category {expected:?} missing from diagnostics (got {:?})",
                tuning_categories
            ));
        }
    }
    DiagnosticsCheckReport {
        overall_status,
        root_causes,
        tuning_categories,
        assertion_errors,
    }
}

fn evaluate_metrics_check(
    metrics_text: &str,
    expect_zero_web: bool,
    expect_zero_ipad: bool,
    expect_bruteforce_failures: bool,
) -> MetricsCheckReport {
    let active_web = parse_prometheus_metric_sum(metrics_text, "idis_web_viewers");
    let active_ipad = parse_prometheus_metric_sum(metrics_text, "idis_ipad_sessions");
    let bf_fail = parse_prometheus_metric_sum_filtered(
        metrics_text,
        "idis_auth_attempts_total",
        Some("outcome=\"invalid_token\""),
    );
    let bf_rl = parse_prometheus_metric_sum_filtered(
        metrics_text,
        "idis_auth_attempts_total",
        Some("outcome=\"rate_limited\""),
    );

    let mut assertion_errors = Vec::new();
    if expect_zero_web {
        match active_web {
            None => assertion_errors.push(
                "missing expected Prometheus gauge idis_web_viewers in /metrics".to_string(),
            ),
            Some(v) if v > 0.0 => assertion_errors.push(format!(
                "leaked active web viewers after disconnect: idis_web_viewers={v}"
            )),
            _ => {}
        }
    }
    if expect_zero_ipad {
        match active_ipad {
            None => assertion_errors.push(
                "missing expected Prometheus gauge idis_ipad_sessions in /metrics".to_string(),
            ),
            Some(v) if v > 0.0 => assertion_errors.push(format!(
                "leaked active iPad sessions after disconnect: idis_ipad_sessions={v}"
            )),
            _ => {}
        }
    }
    if expect_bruteforce_failures && bf_fail.unwrap_or(0.0) < 1.0 {
        assertion_errors.push(format!(
            "expected idis_auth_attempts_total{{outcome=\"invalid_token\"}} >= 1 after brute-force probes, got {:?}",
            bf_fail
        ));
    }
    MetricsCheckReport {
        active_web_viewers: active_web,
        active_ipad_sessions: active_ipad,
        bruteforce_failures: bf_fail,
        bruteforce_rate_limited: bf_rl,
        assertion_errors,
    }
}

fn probe_dual_http_fallback(target: &ParsedHttpUrl) -> Result<u16> {
    if !target.is_tls {
        return Ok(200);
    }
    let plain = target.with_plain_http();
    let resp = http_request(
        &plain,
        &TlsArgs::default(),
        "GET",
        "/api/auth/status",
        &BTreeMap::new(),
        None,
        Duration::from_secs(5),
    )?;
    if resp.status == 200 || resp.status == 301 || resp.status == 302 || resp.status == 307 || resp.status == 308 {
        eprintln!(
            "[dual-http] plain HTTP probe to {} returned HTTP {} (location={:?})",
            plain.origin, resp.status, resp.location
        );
        Ok(resp.status)
    } else {
        bail!(
            "dual-mode plain HTTP probe to {} returned unexpected HTTP {}",
            plain.origin,
            resp.status
        );
    }
}

// ---------------------------------------------------------------------------
// Mode 2: Web Extended Screen Simulator
// ---------------------------------------------------------------------------

fn run_web_client(
    idx: usize,
    args: &WebArgs,
    viewer_url: &ParsedHttpUrl,
    admin_client: Option<&AdminClient>,
    stop: Arc<AtomicBool>,
) -> Result<ClientSummary> {
    let net_cfg = args.common.resolve_net();
    let (mut cur_w, mut cur_h) = args.common.resolve_initial_res()?;
    let cycle_res = args.common.resolve_cycle_res()?;
    let switch_screens = parse_csv_list(args.switch_screens.as_deref());
    let vis_cycle = args
        .visibility_cycle
        .as_deref()
        .map(parse_cycle_pair)
        .transpose()?;
    let pip_cycle = args
        .pip_cycle
        .as_deref()
        .map(parse_cycle_pair)
        .transpose()?;

    let mut shaper = WeakNetShaper::new(net_cfg, args.common.seed.wrapping_add((idx as u64 + 1) * 9973));
    let mut verifier = if args.common.verify_decode {
        Some(MediaPipeSink::spawn_verifier(&args.common.ffmpeg_path, "mp4")?)
    } else {
        None
    };
    let mut preview = if args.common.preview && idx == 0 {
        Some(MediaPipeSink::spawn_preview(
            &args.common.ffplay_path,
            "mp4",
            "idis client_sim [Web]",
        )?)
    } else {
        None
    };

    let started = Instant::now();
    let deadline = if args.common.duration > 0 {
        Some(started + Duration::from_secs(args.common.duration))
    } else {
        None
    };

    let mut summary = ClientSummary {
        client_index: idx,
        mode: "web".to_string(),
        ..Default::default()
    };
    let mut resolutions: BTreeSet<String> = BTreeSet::new();
    let mut cycle_idx = 0usize;
    let mut screen_idx = 0usize;
    let mut frame_gaps_ms: Vec<u64> = Vec::new();
    let mut last_log = Instant::now();
    let mut win_frames = 0u64;
    let mut win_bytes = 0u64;
    let mut mask_rng = SimRng::new(args.common.seed ^ 0xA5A5_5A5A ^ (idx as u64));

    // Optional dual-mode HTTP/HTTPS probe on client #0
    if idx == 0 && args.test_dual_http {
        if let Err(e) = probe_dual_http_fallback(viewer_url) {
            summary
                .integrity_errors
                .push(format!("dual-HTTP viewer probe failed: {e}"));
        }
    }

    // Optional brute-force wrong-password probe on client #0 (before valid login)
    if idx == 0 && args.bruteforce_probes > 0 {
        for attempt in 0..args.bruteforce_probes {
            let bad = serde_json::json!({ "token": format!("wrong-sim-probe-{attempt}") });
            match http_request(
                viewer_url,
                &args.tls,
                "POST",
                "/api/view/login",
                &BTreeMap::new(),
                Some(&bad),
                Duration::from_secs(5),
            ) {
                Ok(resp) if resp.status == 429 || resp.status == 302 => {
                    summary.bruteforce_429s += 1;
                }
                Ok(resp) if resp.status == 401 || resp.status == 403 => {}
                Ok(resp) => {
                    summary.integrity_errors.push(format!(
                        "brute-force probe #{attempt} returned unexpected HTTP {}",
                        resp.status
                    ));
                }
                Err(e) => {
                    summary
                        .integrity_errors
                        .push(format!("brute-force probe #{attempt} transport error: {e}"));
                }
            }
        }
    }

    // Only client #0 drives Admin resolution changes to avoid conflicting writes
    if idx == 0 && (args.common.res.is_some() || !cycle_res.is_empty()) {
        if let Some(adm) = admin_client {
            if let Err(e) = adm.set_web_resolution(cur_w, cur_h) {
                eprintln!("[web #0] note: initial resolution update skipped ({e})");
            }
        }
    }

    while !stop.load(Ordering::Acquire) {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let mut cookies = BTreeMap::new();
        if !args.token.trim().is_empty() {
            let login_body = serde_json::json!({ "token": args.token.trim() });
            let resp = http_request(
                viewer_url,
                &args.tls,
                "POST",
                "/api/view/login",
                &cookies,
                Some(&login_body),
                Duration::from_secs(5),
            )?;
            if resp.status != 200 {
                bail!(
                    "Web viewer login failed: HTTP {} ({})",
                    resp.status,
                    String::from_utf8_lossy(&resp.body).trim()
                );
            }
            absorb_cookies(&mut cookies, &resp.set_cookies);
        }

        if args.request_approval {
            let resp = http_request(
                viewer_url,
                &args.tls,
                "POST",
                "/api/view/request-approval",
                &cookies,
                Some(&serde_json::json!({})),
                Duration::from_secs(30),
            )?;
            absorb_cookies(&mut cookies, &resp.set_cookies);
            if resp.status != 200 {
                bail!(
                    "Web viewer approval rejected: HTTP {} ({})",
                    resp.status,
                    String::from_utf8_lossy(&resp.body).trim()
                );
            }
        }

        // Optional browser fault injection (e.g. `tab_crash`, `mse_quota`, `pip_black_frame`)
        if idx == 0 && summary.faults_injected == 0 {
            if let Some(ref fault_kind) = args.inject_fault {
                let kind = fault_kind.trim();
                if !kind.is_empty() {
                    let payload = serde_json::json!({
                        "event": kind,
                        "data": {
                            "source": "client_sim",
                            "summary": format!("simulated browser fault: {kind}"),
                            "detail": "injected by client_sim --inject-fault",
                        }
                    });
                    match http_request(
                        viewer_url,
                        &args.tls,
                        "POST",
                        "/api/debug/event",
                        &cookies,
                        Some(&payload),
                        Duration::from_secs(5),
                    ) {
                        Ok(r) if r.status == 200 => {
                            summary.faults_injected += 1;
                            eprintln!("[web #0] injected browser fault `{kind}` via /api/debug/event");
                        }
                        Ok(r) => summary.integrity_errors.push(format!(
                            "fault injection `{kind}` rejected: HTTP {}",
                            r.status
                        )),
                        Err(e) => summary
                            .integrity_errors
                            .push(format!("fault injection `{kind}` failed: {e}")),
                    }
                }
            }
        }

        let mut ws = ws_connect(
            viewer_url,
            &args.tls,
            "/ws/stream",
            &cookies,
            args.common.seed.wrapping_add(summary.reconnects * 31 + idx as u64),
        )?;
        ws.set_read_timeout(Some(Duration::from_millis(250)))?;
        ws.set_write_timeout(Some(Duration::from_secs(5)))?;

        if args.p2p_hello {
            let hello = serde_json::json!({
                "type": "p2p_hello",
                "supported": true,
                "can_relay": true,
                "relay_priority": 2,
            })
            .to_string();
            let mk = (mask_rng.next_u64() as u32).to_le_bytes();
            let _ = ws_write_client_frame(&mut ws, 0x1, hello.as_bytes(), mk);
        }

        // Discover assigned viewer ID from Admin API so client #0 can exercise remote control & screen switching
        let mut my_viewer_id: Option<u64> = None;
        let mut control_granted = false;
        if idx == 0 && (args.control || !switch_screens.is_empty()) {
            if let Some(adm) = admin_client {
                for _ in 0..8 {
                    if let Ok(Some(vid)) = adm.find_latest_viewer_id() {
                        my_viewer_id = Some(vid);
                        break;
                    }
                    sleep_interruptible(Duration::from_millis(60), &stop);
                }
                if args.control {
                    if let Some(vid) = my_viewer_id {
                        match adm.grant_viewer_control(vid, true) {
                            Ok(()) => {
                                control_granted = true;
                                eprintln!("[web #0] granted remote control to viewer #{vid}");
                            }
                            Err(e) => summary
                                .integrity_errors
                                .push(format!("admin grant_viewer_control failed: {e}")),
                        }
                    } else {
                        summary
                            .integrity_errors
                            .push("could not discover viewer_id from Admin API for --control".to_string());
                    }
                }
            }
        }

        eprintln!(
            "[web #{idx}] WebSocket connected to {}/ws/stream (tls={}, control={}, net={:?})",
            viewer_url.origin, viewer_url.is_tls, control_granted, args.common.net_profile
        );

        let conn_started = Instant::now();
        let mut last_rotate = Instant::now();
        let mut last_switch = Instant::now();
        let mut last_input = Instant::now();
        let mut input_step = 0u64;
        let mut last_frame_at: Option<Instant> = None;
        let mut expect_init_binary = false;
        let mut expect_sync_media = true;
        let mut last_tfdt: Option<u64> = None;
        let mut last_dim: Option<(u32, u32)> = None;
        let mut visible = true;
        let mut vis_since = Instant::now();
        let mut pip_active = false;
        let mut pip_since = Instant::now();

        while !stop.load(Ordering::Acquire) {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    break;
                }
            }
            if args.common.reconnect_every > 0
                && conn_started.elapsed() >= Duration::from_secs(args.common.reconnect_every)
            {
                summary.reconnects += 1;
                eprintln!("[web #{idx}] simulating reconnect #{}", summary.reconnects);
                break;
            }

            // Tab visibility pause/resume simulation
            if let Some((vis_d, hid_d)) = vis_cycle {
                let target_d = if visible { vis_d } else { hid_d };
                if vis_since.elapsed() >= target_d {
                    visible = !visible;
                    vis_since = Instant::now();
                    let msg = serde_json::json!({
                        "type": "viewer_visibility",
                        "visible": visible,
                    })
                    .to_string();
                    let mk = (mask_rng.next_u64() as u32).to_le_bytes();
                    let _ = ws_write_client_frame(&mut ws, 0x1, msg.as_bytes(), mk);
                    if visible {
                        expect_sync_media = true;
                    }
                    eprintln!("[web #{idx}] sent viewer_visibility={visible}");
                }
            }

            // Picture-in-Picture keep-alive toggle simulation
            if let Some((on_d, off_d)) = pip_cycle {
                let target_d = if pip_active { on_d } else { off_d };
                if pip_since.elapsed() >= target_d {
                    pip_active = !pip_active;
                    pip_since = Instant::now();
                    let msg = serde_json::json!({
                        "type": "viewer_pip",
                        "active": pip_active,
                    })
                    .to_string();
                    let mk = (mask_rng.next_u64() as u32).to_le_bytes();
                    if ws_write_client_frame(&mut ws, 0x1, msg.as_bytes(), mk).is_ok() {
                        summary.pip_toggles += 1;
                        eprintln!("[web #{idx}] sent viewer_pip={pip_active}");
                    }
                }
            }

            // Synthetic remote control input (move/click, 2-finger wheel scroll, text, cursor mode, clipboard)
            if idx == 0
                && control_granted
                && args.input_every > 0
                && last_input.elapsed() >= Duration::from_secs(args.input_every)
            {
                last_input = Instant::now();
                let frames_to_send: Vec<serde_json::Value> = match input_step % 5 {
                    0 => vec![
                        serde_json::json!({"type":"input","kind":"move","x":0.45,"y":0.45}),
                        serde_json::json!({"type":"input","kind":"down","x":0.45,"y":0.45,"right_click":false}),
                        serde_json::json!({"type":"input","kind":"up","x":0.45,"y":0.45}),
                    ],
                    1 => vec![
                        serde_json::json!({"type":"input","kind":"wheel","x":0.5,"y":0.5,"dx":0.0,"dy":-45.0}),
                        serde_json::json!({"type":"input","kind":"wheel","x":0.5,"y":0.5,"dx":0.0,"dy":45.0}),
                    ],
                    2 => vec![
                        serde_json::json!({"type":"viewer_cursor_mode","mode":"client"}),
                        serde_json::json!({"type":"input","kind":"key_text","text":"a"}),
                    ],
                    3 => vec![
                        serde_json::json!({"type":"viewer_cursor_mode","mode":"server"}),
                        serde_json::json!({"type":"input","kind":"down","x":0.3,"y":0.3,"right_click":false}),
                        serde_json::json!({"type":"input","kind":"drag","x":0.4,"y":0.4}),
                        serde_json::json!({"type":"input","kind":"up","x":0.4,"y":0.4}),
                    ],
                    _ => {
                        if args.test_clipboard {
                            vec![
                                serde_json::json!({"type":"clipboard_write","text":"idis-sim-clip"}),
                                serde_json::json!({"type":"clipboard_read"}),
                            ]
                        } else {
                            vec![serde_json::json!({"type":"input","kind":"wheel","x":0.5,"y":0.5,"dx":12.0,"dy":-24.0})]
                        }
                    }
                };
                input_step += 1;
                for ev in frames_to_send {
                    let txt = ev.to_string();
                    let mk = (mask_rng.next_u64() as u32).to_le_bytes();
                    if ws_write_client_frame(&mut ws, 0x1, txt.as_bytes(), mk).is_ok() {
                        summary.control_inputs_sent += 1;
                    }
                }
            }

            // Live multi-screen hot-switching via Admin API
            if idx == 0
                && !switch_screens.is_empty()
                && args.switch_every > 0
                && last_switch.elapsed() >= Duration::from_secs(args.switch_every)
            {
                last_switch = Instant::now();
                if let (Some(adm), Some(vid)) = (admin_client, my_viewer_id) {
                    let target = &switch_screens[screen_idx % switch_screens.len()];
                    screen_idx += 1;
                    let req_target = if target.eq_ignore_ascii_case("default") {
                        None
                    } else {
                        Some(target.as_str())
                    };
                    match adm.set_viewer_screen(vid, req_target) {
                        Ok(()) => {
                            summary.screen_switches += 1;
                            expect_sync_media = true;
                            eprintln!("[web #0] hot-switched viewer #{vid} screen -> {target}");
                        }
                        Err(e) => summary
                            .integrity_errors
                            .push(format!("admin screen switch -> {target} failed: {e}")),
                    }
                }
            }

            // Live resolution/rotation via Admin API (client #0)
            if idx == 0
                && args.common.rotate_every > 0
                && last_rotate.elapsed() >= Duration::from_secs(args.common.rotate_every)
            {
                last_rotate = Instant::now();
                if let Some(adm) = admin_client {
                    if !cycle_res.is_empty() {
                        cycle_idx = (cycle_idx + 1) % cycle_res.len();
                        let (nw, nh) = cycle_res[cycle_idx];
                        cur_w = nw;
                        cur_h = nh;
                    } else {
                        std::mem::swap(&mut cur_w, &mut cur_h);
                    }
                    summary.rotations_sent += 1;
                    match adm.set_web_resolution(cur_w, cur_h) {
                        Ok(()) => eprintln!("[web #0] switched Web resolution -> {cur_w}x{cur_h}"),
                        Err(e) => summary
                            .integrity_errors
                            .push(format!("admin resolution switch failed: {e}")),
                    }
                }
            }

            match ws_read_server_frame(&mut ws) {
                Ok(WsFrame::Text(txt)) => {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                        match v.get("type").and_then(|t| t.as_str()) {
                            Some("init") => {
                                let w = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                                let h = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                                if w > 0 && h > 0 {
                                    last_dim = Some((w, h));
                                    resolutions.insert(format!("{w}x{h}"));
                                }
                                expect_init_binary = true;
                                expect_sync_media = true;
                                if v.get("reset").and_then(|x| x.as_bool()).unwrap_or(false) {
                                    last_tfdt = None;
                                }
                            }
                            Some("control_state") => {
                                if let Some(g) = v.get("granted").and_then(|x| x.as_bool()) {
                                    control_granted = g;
                                }
                            }
                            Some("clipboard_data") | Some("clipboard_ack") => {
                                summary.clipboard_acks += 1;
                            }
                            Some("p2p_role") => {
                                let role = v.get("role").and_then(|x| x.as_str()).unwrap_or("?");
                                eprintln!("[web #{idx}] P2P role assigned: {role}");
                            }
                            _ => {}
                        }
                    }
                }
                Ok(WsFrame::Binary(bin)) => {
                    shaper.pace_receive(bin.len(), &stop);
                    if bin.len() < 9 {
                        summary.integrity_errors.push(format!(
                            "truncated binary WebSocket segment ({}B)",
                            bin.len()
                        ));
                        continue;
                    }
                    let tag = bin[0];
                    let fmp4_bytes = &bin[1..];
                    let seg = inspect_fmp4_segment(fmp4_bytes);
                    let is_init = tag == 0x01
                        && seg.top_boxes.contains(b"ftyp")
                        && seg.top_boxes.contains(b"moov");
                    let is_media = (tag == 0x02 || tag == 0x03)
                        && seg.top_boxes.contains(b"moof")
                        && seg.top_boxes.contains(b"mdat");

                    if is_init {
                        summary.init_segments += 1;
                        expect_init_binary = false;
                        expect_sync_media = true;
                        last_tfdt = None;
                        if let Some(ref mut v) = verifier {
                            v.write_bytes(fmp4_bytes);
                        }
                        if let Some(ref mut p) = preview {
                            p.write_bytes(fmp4_bytes);
                        }
                    } else if is_media {
                        if expect_init_binary {
                            summary
                                .integrity_errors
                                .push("received media segment before expected fMP4 init segment".to_string());
                            expect_init_binary = false;
                        }
                        let now = Instant::now();
                        if !visible && !pip_active && vis_since.elapsed() > Duration::from_millis(500) {
                            summary.leaked_paused_frames += 1;
                        }
                        if let Some(prev) = last_frame_at {
                            let gap_ms = now.duration_since(prev).as_millis() as u64;
                            if visible || pip_active {
                                summary.max_frame_gap_ms = summary.max_frame_gap_ms.max(gap_ms);
                                frame_gaps_ms.push(gap_ms);
                            }
                        }
                        last_frame_at = Some(now);

                        let is_sync = seg.is_sync_sample.unwrap_or(tag == 0x02);
                        if (tag == 0x02) != is_sync {
                            summary.integrity_errors.push(format!(
                                "WS media tag 0x{tag:02x} disagreed with fMP4 trun sync={is_sync}"
                            ));
                        }
                        if expect_sync_media && !is_sync {
                            summary.integrity_errors.push(
                                "first fMP4 media segment after init/reset was not a sync IDR sample"
                                    .to_string(),
                            );
                        }
                        expect_sync_media = false;
                        if let Some(tfdt) = seg.tfdt {
                            if let Some(prev_t) = last_tfdt {
                                if tfdt < prev_t {
                                    summary.integrity_errors.push(format!(
                                        "fMP4 tfdt regressed: {tfdt} < {prev_t}"
                                    ));
                                }
                            }
                            last_tfdt = Some(tfdt);
                        }

                        summary.frames_received += 1;
                        if is_sync {
                            summary.keyframes_received += 1;
                        }
                        summary.bytes_received += fmp4_bytes.len() as u64;
                        win_frames += 1;
                        win_bytes += fmp4_bytes.len() as u64;

                        if let Some(ref mut v) = verifier {
                            v.write_bytes(fmp4_bytes);
                        }
                        if let Some(ref mut p) = preview {
                            p.write_bytes(fmp4_bytes);
                        }
                    } else {
                        summary.integrity_errors.push(format!(
                            "unrecognized binary WebSocket segment (tag=0x{tag:02x}, {}B, boxes={:?})",
                            bin.len(),
                            seg.top_boxes
                        ));
                    }
                }
                Ok(WsFrame::Ping(payload)) => {
                    let delay = shaper.compute_delay();
                    if !delay.is_zero() {
                        sleep_interruptible(delay, &stop);
                    }
                    let mk = (mask_rng.next_u64() as u32).to_le_bytes();
                    if ws_write_client_frame(&mut ws, 0xA, &payload, mk).is_ok() {
                        summary.pings_ok += 1;
                    }
                }
                Ok(WsFrame::Pong) => {}
                Ok(WsFrame::Close(code)) => {
                    eprintln!("[web #{idx}] WebSocket closed by host (code={code:?})");
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => {
                    eprintln!("[web #{idx}] WebSocket read error: {e}");
                    break;
                }
            }

            if last_log.elapsed() >= Duration::from_secs(2) {
                let dt = last_log.elapsed().as_secs_f64().max(0.001);
                let fps = win_frames as f64 / dt;
                let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                eprintln!(
                    "[web #{idx}] live: {:.1} fps | {:.2} Mbps | total={} (idr={}, init={}) | dim={:?} | ctrl_in={} | sw={} | err={}",
                    fps,
                    mbps,
                    summary.frames_received,
                    summary.keyframes_received,
                    summary.init_segments,
                    last_dim.unwrap_or((0, 0)),
                    summary.control_inputs_sent,
                    summary.screen_switches,
                    summary.integrity_errors.len()
                );
                last_log = Instant::now();
                win_frames = 0;
                win_bytes = 0;
            }
        }
    }

    if let Some(v) = verifier {
        summary.decode_errors = v.finish();
    }
    if let Some(p) = preview {
        let _ = p.finish();
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    summary.elapsed_secs = (elapsed * 100.0).round() / 100.0;
    summary.avg_fps = (summary.frames_received as f64 / elapsed * 10.0).round() / 10.0;
    summary.avg_mbps =
        ((summary.bytes_received as f64 * 8.0) / (elapsed * 1_000_000.0) * 100.0).round() / 100.0;
    summary.resolutions_seen = resolutions.into_iter().collect();
    summary.stalls_injected = shaper.stalls_injected;
    if summary.leaked_paused_frames > 0 {
        summary.integrity_errors.push(format!(
            "{} frame(s) leaked while tab hidden past grace window",
            summary.leaked_paused_frames
        ));
    }
    finalize_gap_percentiles(&mut summary, &mut frame_gaps_ms);
    Ok(summary)
}

fn spawn_loopback_usb_peertalk_server(
    registry: Arc<idis::session::SessionRegistry>,
    stop: Arc<AtomicBool>,
) -> Result<(u16, thread::JoinHandle<()>)> {
    use idis::transport::usbmux::{serve_peertalk_stream, UsbmuxStream};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, peer)) => {
                    let _ = sock.set_nonblocking(false);
                    let reg = registry.clone();
                    thread::spawn(move || {
                        let _ = serve_peertalk_stream(
                            UsbmuxStream::Tcp(sock),
                            format!("{peer}:sim-usb"),
                            reg,
                        );
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Ok((port, handle))
}

fn run_pareto_matrix(args: &MatrixArgs, stop: Arc<AtomicBool>) -> Result<()> {
    use idis::config::AppConfig;
    use idis::platform::mock::MockBackend;
    use idis::session::SessionRegistry;
    use idis::transport::wifi::start_wifi_server;
    use idis::web::{start_web_server, LogBuffer};

    let profiles = [
        NetProfile::Lan,
        NetProfile::WifiPsm,
        NetProfile::WifiBusy,
        NetProfile::WifiWeak,
        NetProfile::LossyBurst,
        NetProfile::RecoveryWave,
    ];

    let is_usb = args.target.eq_ignore_ascii_case("usb");
    let is_ipad = args.target.eq_ignore_ascii_case("ipad") || is_usb;
    let mut _wifi_guard = None;
    let mut _web_guard = None;
    let mut _usb_handle = None;
    let host_stop = Arc::new(AtomicBool::new(false));

    let (eff_admin_url, eff_admin_token, eff_token, eff_host, eff_port) = if args.self_host {
        let mut cfg = AppConfig::parse_from(["idis"]);
        cfg.telemetry_port = 0;
        cfg.data_port = 0;
        cfg.auto_accept = true;
        cfg.no_confirm = false;
        cfg.allow_input = true;
        cfg.mock = true;
        cfg.wifi = is_ipad && !is_usb;
        cfg.no_bonjour = true;
        cfg.no_usb = true;
        cfg.web = !is_ipad;
        cfg.web_bind = "127.0.0.1:0".to_string();
        cfg.max_web_viewers = 4;
        cfg.web_view_token = Some("matrix-pass".to_string());
        cfg.config_file = Some("none".to_string());

        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
        let web_srv = start_web_server(
            "127.0.0.1:0",
            None,
            if is_ipad { None } else { cfg.web_view_token.clone() },
            registry.clone(),
            LogBuffer::new(),
            host_stop.clone(),
        )?;
        let adm_url = format!("http://{}", web_srv.addr);
        _web_guard = Some(web_srv);

        if is_usb {
            let (port, handle) =
                spawn_loopback_usb_peertalk_server(registry.clone(), host_stop.clone())?;
            _usb_handle = Some(handle);
            (adm_url, None, String::new(), "127.0.0.1".to_string(), port)
        } else if is_ipad {
            let srv = start_wifi_server(cfg, backend, registry, host_stop.clone())?;
            let port = srv.telemetry_addr.port();
            _wifi_guard = Some(srv);
            (adm_url, None, String::new(), "127.0.0.1".to_string(), port)
        } else {
            (adm_url, None, "matrix-pass".to_string(), "127.0.0.1".to_string(), 0)
        }
    } else {
        (
            args.admin_url.clone(),
            args.admin_token.clone(),
            args.token.clone(),
            args.host.clone(),
            args.port,
        )
    };

    let admin_client = if !eff_admin_url.trim().is_empty() {
        AdminClient::connect(&eff_admin_url, eff_admin_token.as_deref(), args.tls.clone()).ok()
    } else {
        None
    };

    let mut rows: Vec<RunSummary> = Vec::new();
    let mut all_passed = true;

    for (p_idx, profile) in profiles.iter().copied().enumerate() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let common = CommonArgs {
            preset: DevicePreset::IpadAir,
            res: None,
            cycle_res: Some("1280x720,720x1280".to_string()),
            rotate_every: (args.per_profile_secs / 2).max(2),
            net_profile: profile,
            latency_ms: None,
            jitter_ms: None,
            bandwidth_kbps: None,
            stall_prob: None,
            stall_ms: None,
            drop_ack_rate: None,
            reconnect_every: 0,
            seed: args.seed.wrapping_add(p_idx as u64 * 101),
            clients: 1,
            duration: args.per_profile_secs.max(3),
            min_frames: 3,
            verify_decode: args.verify_decode,
            preview: false,
            ffmpeg_path: "ffmpeg".to_string(),
            ffplay_path: "ffplay".to_string(),
            json_summary: args.json_summary,
            strict: true,
        };
        let summary = if is_ipad {
            let ia = IpadArgs {
                transport: if is_usb { IpadTransport::Usb } else { IpadTransport::Wifi },
                host: eff_host.clone(),
                port: eff_port,
                admin_url: if eff_admin_url.is_empty() { None } else { Some(eff_admin_url.clone()) },
                admin_token: eff_admin_token.clone(),
                proto: 5,
                uid: format!("matrix-ipad-{p_idx}"),
                name: Some(format!("Matrix {} {profile:?}", if is_usb { "USB" } else { "iPad" })),
                ios_version: "12.5.8".to_string(),
                send_touch_every: 0,
                edge_gesture_every: 0,
                edge_gesture_slot: SimEdgeSlot::Lt,
                decode_delay_ms: 0,
                pause_cycle: None,
                ping_every: 2,
                tls: args.tls.clone(),
                verify: VerificationArgs::default(),
                common: common.clone(),
            };
            run_ipad_client(0, &ia, stop.clone())?
        } else {
            let adm = admin_client
                .as_ref()
                .ok_or_else(|| anyhow!("Admin API required for Web matrix discovery"))?;
            let v_raw = adm.discover_viewer_url()?;
            let v_url = parse_http_url(&v_raw)?;
            let wa = WebArgs {
                viewer_url: Some(v_raw),
                admin_url: eff_admin_url.clone(),
                admin_token: eff_admin_token.clone(),
                token: eff_token.clone(),
                request_approval: false,
                p2p_hello: false,
                visibility_cycle: None,
                pip_cycle: None,
                control: false,
                input_every: 2,
                test_clipboard: false,
                switch_screens: None,
                switch_every: 4,
                inject_fault: None,
                bruteforce_probes: 0,
                test_dual_http: false,
                tls: args.tls.clone(),
                verify: VerificationArgs::default(),
                common: common.clone(),
            };
            run_web_client(0, &wa, &v_url, Some(adm), stop.clone())?
        };

        let (diag_rep, met_rep) = run_post_checks(
            admin_client.as_ref(),
            &args.verify,
            !is_ipad,
            is_ipad,
            false,
        );
        let diag_ok = diag_rep
            .as_ref()
            .map(|d| d.assertion_errors.is_empty())
            .unwrap_or(true);
        let met_ok = met_rep
            .as_ref()
            .map(|m| m.assertion_errors.is_empty())
            .unwrap_or(true);

        let passed = summary.frames_received >= common.min_frames
            && summary.integrity_errors.is_empty()
            && summary.decode_errors.is_empty()
            && diag_ok
            && met_ok;
        if !passed {
            all_passed = false;
        }
        rows.push(RunSummary {
            mode: if is_usb {
                "usb"
            } else if is_ipad {
                "ipad"
            } else {
                "web"
            }
            .to_string(),
            net_profile: format!("{profile:?}").to_lowercase(),
            total_frames: summary.frames_received,
            total_bytes: summary.bytes_received,
            total_integrity_errors: summary.integrity_errors.len(),
            total_decode_errors: summary.decode_errors.len(),
            clients: vec![summary],
            diagnostics: diag_rep,
            metrics: met_rep,
            passed,
        });
    }

    host_stop.store(true, Ordering::SeqCst);
    if let Some(mut srv) = _wifi_guard {
        srv.stop();
    }
    if let Some(h) = _usb_handle {
        let _ = h.join();
    }
    drop(_web_guard);

    if args.json_summary {
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        println!(
            "\n### idis 4D Pareto Scenario Matrix Scorecard ({})\n",
            if is_usb {
                "usb"
            } else if is_ipad {
                "ipad"
            } else {
                "web"
            }
        );
        println!("| Profile | FPS | Mbps | Gap p50/p95/p99 (ms) | Stall % | IDR % | Resolutions | Errors | Status |");
        println!("|---|---:|---:|---|---:|---:|---|---:|---|");
        for r in &rows {
            let c = &r.clients[0];
            println!(
                "| `{}` | {:.1} | {:.2} | {}/{}/{} | {:.1}% | {:.1}% | `{}` | {} / {} | {} |",
                r.net_profile,
                c.avg_fps,
                c.avg_mbps,
                c.frame_gap_p50_ms,
                c.frame_gap_p95_ms,
                c.frame_gap_p99_ms,
                c.stall_ratio_pct,
                c.idr_ratio * 100.0,
                c.resolutions_seen.join(","),
                r.total_integrity_errors,
                r.total_decode_errors,
                if r.passed { "PASS" } else { "FAIL" }
            );
        }
    }

    if !all_passed {
        std::process::exit(1);
    }
    Ok(())
}

fn run_post_checks(
    admin_client: Option<&AdminClient>,
    verify: &VerificationArgs,
    expect_zero_web: bool,
    expect_zero_ipad: bool,
    expect_bruteforce: bool,
) -> (Option<DiagnosticsCheckReport>, Option<MetricsCheckReport>) {
    let Some(adm) = admin_client else {
        return (None, None);
    };
    let diag = if verify.check_diagnostics
        || verify.forbid_tuning.is_some()
        || verify.expect_tuning.is_some()
    {
        match adm.analyze_diagnostics("auto") {
            Ok(val) => Some(evaluate_diagnostics_check(&val, verify)),
            Err(e) => Some(DiagnosticsCheckReport {
                overall_status: "error".to_string(),
                assertion_errors: vec![format!("diagnostics analyze request failed: {e}")],
                ..Default::default()
            }),
        }
    } else {
        None
    };

    let met = if verify.check_metrics {
        // Give host worker a short grace window to finish deregistering closed sockets
        thread::sleep(Duration::from_millis(250));
        match adm.fetch_metrics() {
            Ok(txt) => Some(evaluate_metrics_check(
                &txt,
                expect_zero_web,
                expect_zero_ipad,
                expect_bruteforce,
            )),
            Err(e) => Some(MetricsCheckReport {
                assertion_errors: vec![format!("metrics fetch failed: {e}")],
                ..Default::default()
            }),
        }
    } else {
        None
    };

    (diag, met)
}

#[derive(Debug, Serialize)]
struct SoakCycleReport {
    cycle: u32,
    frames_received: u64,
    avg_fps: f64,
    control_inputs_sent: u64,
    screen_switches: u64,
    integrity_errors: Vec<String>,
    decode_errors: Vec<String>,
    diagnostics: Option<DiagnosticsCheckReport>,
    metrics: Option<MetricsCheckReport>,
    passed: bool,
}

#[derive(Debug, Serialize)]
struct SoakSummary {
    cycles_completed: usize,
    all_passed: bool,
    cycles: Vec<SoakCycleReport>,
}

fn run_soak_mode(args: &SoakArgs, stop: Arc<AtomicBool>) -> Result<SoakSummary> {
    use idis::config::AppConfig;
    use idis::platform::mock::MockBackend;
    use idis::session::SessionRegistry;
    use idis::web::{start_web_server, LogBuffer};

    let host_stop = Arc::new(AtomicBool::new(false));
    let mut _web_guard = None;

    let (eff_admin_url, eff_admin_token, eff_token) = if args.self_host {
        let mut cfg = AppConfig::parse_from(["idis"]);
        cfg.auto_accept = true;
        cfg.allow_input = true;
        cfg.mock = true;
        cfg.wifi = false;
        cfg.no_bonjour = true;
        cfg.no_usb = true;
        cfg.web = true;
        cfg.web_bind = "127.0.0.1:0".to_string();
        cfg.max_web_viewers = 4;
        cfg.web_view_token = Some("soak-pass".to_string());
        cfg.config_file = Some("none".to_string());

        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend));
        let web_srv = start_web_server(
            "127.0.0.1:0",
            Some("soak-admin".to_string()),
            cfg.web_view_token.clone(),
            registry,
            LogBuffer::new(),
            host_stop.clone(),
        )?;
        let adm_url = format!("http://{}", web_srv.addr);
        _web_guard = Some(web_srv);
        (adm_url, Some("soak-admin".to_string()), "soak-pass".to_string())
    } else {
        (
            args.admin_url.clone(),
            args.admin_token.clone(),
            args.token.clone(),
        )
    };

    let admin_client = AdminClient::connect(&eff_admin_url, eff_admin_token.as_deref(), args.tls.clone())?;
    let viewer_raw = match args.viewer_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => u.to_string(),
        None => admin_client.discover_viewer_url()?,
    };
    let viewer_url = parse_http_url(&viewer_raw)?;

    let mut verify = args.verify.clone();
    // Soak mode always validates post-idle metrics leak check + diagnostics by default
    verify.check_metrics = true;
    verify.check_diagnostics = true;

    let mut reports = Vec::new();
    let mut all_passed = true;

    for cycle in 1..=args.cycles.max(1) {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let total_cycle_dur = args.active_secs.max(2) + args.pause_secs;
        let vis_cycle = if args.pause_secs > 0 {
            Some(format!("{}:{}", args.active_secs.max(2), args.pause_secs))
        } else {
            None
        };
        let wa = WebArgs {
            viewer_url: Some(viewer_raw.clone()),
            admin_url: eff_admin_url.clone(),
            admin_token: eff_admin_token.clone(),
            token: eff_token.clone(),
            request_approval: false,
            p2p_hello: false,
            visibility_cycle: vis_cycle,
            pip_cycle: args.pip_cycle.clone(),
            control: args.control,
            input_every: 1,
            test_clipboard: args.control,
            switch_screens: args.switch_screens.clone(),
            switch_every: 2,
            inject_fault: None,
            bruteforce_probes: 0,
            test_dual_http: false,
            tls: args.tls.clone(),
            verify: VerificationArgs::default(),
            common: CommonArgs {
                preset: DevicePreset::Hd,
                res: None,
                cycle_res: None,
                rotate_every: 0,
                net_profile: args.net_profile,
                latency_ms: None,
                jitter_ms: None,
                bandwidth_kbps: None,
                stall_prob: None,
                stall_ms: None,
                drop_ack_rate: None,
                reconnect_every: 0,
                seed: args.seed.wrapping_add(cycle as u64 * 997),
                clients: 1,
                duration: total_cycle_dur,
                min_frames: 2,
                verify_decode: args.verify_decode,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: args.json_summary,
                strict: true,
            },
        };
        let summary = run_web_client(0, &wa, &viewer_url, Some(&admin_client), stop.clone())?;
        if args.idle_secs > 0 {
            sleep_interruptible(Duration::from_secs(args.idle_secs), &stop);
        }
        let (diag, met) = run_post_checks(Some(&admin_client), &verify, true, false, false);
        let diag_ok = diag.as_ref().map(|d| d.assertion_errors.is_empty()).unwrap_or(true);
        let met_ok = met.as_ref().map(|m| m.assertion_errors.is_empty()).unwrap_or(true);
        let passed = summary.frames_received >= 2
            && summary.integrity_errors.is_empty()
            && summary.decode_errors.is_empty()
            && diag_ok
            && met_ok;
        if !passed {
            all_passed = false;
        }
        reports.push(SoakCycleReport {
            cycle,
            frames_received: summary.frames_received,
            avg_fps: summary.avg_fps,
            control_inputs_sent: summary.control_inputs_sent,
            screen_switches: summary.screen_switches,
            integrity_errors: summary.integrity_errors,
            decode_errors: summary.decode_errors,
            diagnostics: diag,
            metrics: met,
            passed,
        });
    }

    host_stop.store(true, Ordering::SeqCst);
    drop(_web_guard);

    let out = SoakSummary {
        cycles_completed: reports.len(),
        all_passed,
        cycles: reports,
    };
    if args.json_summary {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("\n### idis Soak Lifecycle Scorecard\n");
        println!("| Cycle | Frames | Avg FPS | Control Inputs | Screen Switches | Active Viewers After Idle | Diagnostics | Status |");
        println!("|---:|---:|---:|---:|---:|---:|---|---|");
        for c in &out.cycles {
            let leaked = c
                .metrics
                .as_ref()
                .and_then(|m| m.active_web_viewers)
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| "-".to_string());
            let diag_s = c
                .diagnostics
                .as_ref()
                .map(|d| d.overall_status.as_str())
                .unwrap_or("-");
            println!(
                "| #{} | {} | {:.1} | {} | {} | {} | `{}` | {} |",
                c.cycle,
                c.frames_received,
                c.avg_fps,
                c.control_inputs_sent,
                c.screen_switches,
                leaked,
                diag_s,
                if c.passed { "PASS" } else { "FAIL" }
            );
        }
    }
    Ok(out)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let _ = ctrlc::set_handler(move || {
        stop_c.store(true, Ordering::Release);
    });

    let (mode_name, common, summaries, admin_client, verify_cfg, expect_bruteforce) = match cli.mode {
        SimMode::Matrix(args) => return run_pareto_matrix(&args, stop),
        SimMode::Soak(args) => {
            let out = run_soak_mode(&args, stop)?;
            if !out.all_passed {
                std::process::exit(1);
            }
            return Ok(());
        }
        SimMode::Ipad(args) => {
            let mode_label = if args.transport == IpadTransport::Usb {
                "usb"
            } else {
                "ipad"
            };
            let admin_client = args
                .admin_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|u| AdminClient::connect(u, args.admin_token.as_deref(), args.tls.clone()))
                .transpose()?;
            let count = args.common.clients.max(1);
            let mut handles = Vec::with_capacity(count);
            for i in 0..count {
                let a = args.clone();
                let s = stop.clone();
                handles.push(thread::spawn(move || run_ipad_client(i, &a, s)));
            }
            let mut results = Vec::with_capacity(count);
            for h in handles {
                let r = h
                    .join()
                    .map_err(|_| anyhow!("ipad simulator worker panicked"))??;
                results.push(r);
            }
            (
                mode_label.to_string(),
                args.common,
                results,
                admin_client,
                args.verify,
                false,
            )
        }
        SimMode::Web(args) => {
            let admin_client = if !args.admin_url.trim().is_empty() {
                match AdminClient::connect(&args.admin_url, args.admin_token.as_deref(), args.tls.clone()) {
                    Ok(c) => Some(c),
                    Err(e) if args.viewer_url.is_some() => {
                        eprintln!("[web] note: Admin API unavailable ({e}); proceeding with --viewer-url");
                        None
                    }
                    Err(e) => return Err(e),
                }
            } else {
                None
            };
            let viewer_raw = match args.viewer_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => {
                    let adm = admin_client
                        .as_ref()
                        .ok_or_else(|| anyhow!("pass --viewer-url or a valid --admin-url"))?;
                    adm.discover_viewer_url()?
                }
            };
            let viewer_parsed = parse_http_url(&viewer_raw)?;
            let count = args.common.clients.max(1);
            let mut handles = Vec::with_capacity(count);
            for i in 0..count {
                let a = args.clone();
                let v = viewer_parsed.clone();
                let adm = admin_client.clone();
                let s = stop.clone();
                handles.push(thread::spawn(move || {
                    run_web_client(i, &a, &v, adm.as_ref(), s)
                }));
            }
            let mut results = Vec::with_capacity(count);
            for h in handles {
                let r = h
                    .join()
                    .map_err(|_| anyhow!("web simulator worker panicked"))??;
                results.push(r);
            }
            let bf = args.bruteforce_probes > 0;
            (
                "web".to_string(),
                args.common,
                results,
                admin_client,
                args.verify,
                bf,
            )
        }
    };

    let (diagnostics, metrics) = run_post_checks(
        admin_client.as_ref(),
        &verify_cfg,
        mode_name == "web",
        mode_name == "ipad" || mode_name == "usb",
        expect_bruteforce,
    );

    let total_frames: u64 = summaries.iter().map(|s| s.frames_received).sum();
    let total_bytes: u64 = summaries.iter().map(|s| s.bytes_received).sum();
    let total_integrity_errors: usize = summaries.iter().map(|s| s.integrity_errors.len()).sum();
    let total_decode_errors: usize = summaries.iter().map(|s| s.decode_errors.len()).sum();
    let diag_ok = diagnostics
        .as_ref()
        .map(|d| d.assertion_errors.is_empty())
        .unwrap_or(true);
    let metrics_ok = metrics
        .as_ref()
        .map(|m| m.assertion_errors.is_empty())
        .unwrap_or(true);
    let passed = total_frames >= common.min_frames
        && (!common.strict
            || (total_integrity_errors == 0 && total_decode_errors == 0 && diag_ok && metrics_ok));

    let report = RunSummary {
        mode: mode_name,
        net_profile: format!("{:?}", common.net_profile).to_lowercase(),
        clients: summaries,
        total_frames,
        total_bytes,
        total_integrity_errors,
        total_decode_errors,
        diagnostics,
        metrics,
        passed,
    };

    if common.json_summary {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("\n=== idis client_sim summary ({}) ===", report.mode);
        for c in &report.clients {
            println!(
                "  client #{}: {} frames ({} IDR={:.1}%, {} init) | {:.1} fps | {:.2} Mbps | gap p50/p95/p99/max={}/{}/{}/{}ms (stall {:.1}%) | res={:?} | rot={} | sw={} | ctrl_in={} | gest={} | pip={} | err={} | decode_err={}",
                c.client_index,
                c.frames_received,
                c.keyframes_received,
                c.idr_ratio * 100.0,
                c.init_segments,
                c.avg_fps,
                c.avg_mbps,
                c.frame_gap_p50_ms,
                c.frame_gap_p95_ms,
                c.frame_gap_p99_ms,
                c.max_frame_gap_ms,
                c.stall_ratio_pct,
                c.resolutions_seen,
                c.rotations_sent,
                c.screen_switches,
                c.control_inputs_sent,
                c.edge_gestures_sent,
                c.pip_toggles,
                c.integrity_errors.len(),
                c.decode_errors.len()
            );
            for e in &c.integrity_errors {
                println!("    [integrity] {e}");
            }
            for e in &c.decode_errors {
                println!("    [decode] {e}");
            }
        }
        if let Some(ref d) = report.diagnostics {
            println!(
                "  diagnostics: status={} | root_causes={:?} | tuning={:?} | errors={:?}",
                d.overall_status, d.root_causes, d.tuning_categories, d.assertion_errors
            );
        }
        if let Some(ref m) = report.metrics {
            println!(
                "  metrics: active_web={:?} | active_ipad={:?} | bf_fail={:?} | bf_rl={:?} | errors={:?}",
                m.active_web_viewers,
                m.active_ipad_sessions,
                m.bruteforce_failures,
                m.bruteforce_rate_limited,
                m.assertion_errors
            );
        }
        println!(
            "Result: {} (total_frames={}, integrity_errors={}, decode_errors={})",
            if report.passed { "PASS" } else { "FAIL" },
            report.total_frames,
            report.total_integrity_errors,
            report.total_decode_errors
        );
    }

    if !report.passed {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use idis::config::AppConfig;
    use idis::fmp4::Fmp4Muxer;
    use idis::platform::mock::{MockBackend, SYNTHETIC_H264_ANNEX_B};
    use idis::session::SessionRegistry;
    use idis::transport::wifi::start_wifi_server;
    use idis::web::{start_web_server, LogBuffer};

    fn sim_test_config() -> AppConfig {
        let mut cfg = AppConfig::parse_from(["idis"]);
        cfg.telemetry_port = 0;
        cfg.data_port = 0;
        cfg.auto_accept = true;
        cfg.no_confirm = false;
        cfg.allow_input = true;
        cfg.mock = true;
        cfg.wifi = true;
        cfg.no_bonjour = true;
        cfg.no_usb = true;
        cfg.web = true;
        cfg.web_bind = "127.0.0.1:0".to_string();
        cfg.max_web_viewers = 4;
        cfg.web_view_token = Some("sim-pass-2026".to_string());
        cfg.config_file = Some("none".to_string());
        cfg
    }

    #[test]
    fn helpers_parse_resolutions_shape_weak_net_and_validate_fmp4() {
        assert_eq!(parse_resolution("1920x1080").unwrap(), (1920, 1080));
        assert_eq!(parse_resolution("1171x2533").unwrap(), (1170, 2532));
        assert!(parse_resolution("100x100").is_err());

        let mut shaper = WeakNetShaper::new(NetProfile::WifiWeak.defaults(), 42);
        let d = shaper.compute_delay();
        assert!(d <= Duration::from_millis(90 + 60 + 500));

        let mut muxer = Fmp4Muxer::new(30);
        let c1 = muxer.mux_frame(1280, 720, SYNTHETIC_H264_ANNEX_B).unwrap();
        let init_info = inspect_fmp4_segment(c1.init_segment.as_ref().unwrap());
        assert!(init_info.top_boxes.contains(b"ftyp"));
        assert!(init_info.top_boxes.contains(b"moov"));

        let m1 = inspect_fmp4_segment(&c1.media_segment);
        assert!(m1.top_boxes.contains(b"moof"));
        assert!(m1.top_boxes.contains(b"mdat"));
        assert_eq!(m1.is_sync_sample, Some(true));
        assert!(m1.tfdt.is_some());
    }

    #[test]
    fn ipad_simulator_handles_multi_res_rotation_and_weak_net_e2e() {
        let cfg = sim_test_config();
        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut srv =
            start_wifi_server(cfg, backend.clone(), registry.clone(), stop.clone()).unwrap();

        let args = IpadArgs {
            transport: IpadTransport::Wifi,
            host: "127.0.0.1".to_string(),
            port: srv.telemetry_addr.port(),
            admin_url: None,
            admin_token: None,
            proto: 5,
            uid: "sim-e2e-ipad".to_string(),
            name: Some("Sim iPad E2E".to_string()),
            ios_version: "12.5.8".to_string(),
            send_touch_every: 1,
            edge_gesture_every: 1,
            edge_gesture_slot: SimEdgeSlot::Lt,
            decode_delay_ms: 0,
            pause_cycle: None,
            ping_every: 1,
            tls: TlsArgs::default(),
            verify: VerificationArgs::default(),
            common: CommonArgs {
                preset: DevicePreset::IpadAir,
                res: None,
                cycle_res: Some("1280x720,720x1280,1024x768".to_string()),
                rotate_every: 1,
                net_profile: NetProfile::WifiBusy,
                latency_ms: Some(15),
                jitter_ms: Some(10),
                bandwidth_kbps: Some(8_000),
                stall_prob: Some(0.05),
                stall_ms: Some(60),
                drop_ack_rate: Some(0.0),
                reconnect_every: 0,
                seed: 12345,
                clients: 1,
                duration: 3,
                min_frames: 5,
                verify_decode: false,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: false,
                strict: true,
            },
        };

        let summary = run_ipad_client(0, &args, stop.clone()).unwrap();
        stop.store(true, Ordering::SeqCst);
        srv.stop();

        assert!(
            summary.frames_received >= 5,
            "expected >=5 frames, got {}",
            summary.frames_received
        );
        assert!(summary.rotations_sent >= 1, "expected >=1 resolution rotation");
        assert!(
            summary.resolutions_seen.len() >= 2,
            "expected >=2 distinct resolutions, got {:?}",
            summary.resolutions_seen
        );
        assert!(summary.pings_ok >= 1, "expected >=1 successful Ping RTT");
        assert!(
            summary.integrity_errors.is_empty(),
            "unexpected integrity errors: {:?}",
            summary.integrity_errors
        );
    }

    #[test]
    fn web_simulator_handles_autodiscovery_rotation_p2p_and_weak_net_e2e() {
        let cfg = sim_test_config();
        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let web_srv = start_web_server(
            "127.0.0.1:0",
            None,
            cfg.web_view_token.clone(),
            registry.clone(),
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();

        let admin_base = format!("http://{}", web_srv.addr);
        let admin_client = AdminClient::connect(&admin_base, None, TlsArgs::default()).unwrap();
        let discovered_viewer = admin_client.discover_viewer_url().unwrap();
        let viewer_parsed = parse_http_url(&discovered_viewer).unwrap();

        let args = WebArgs {
            viewer_url: None,
            admin_url: admin_base,
            admin_token: None,
            token: "sim-pass-2026".to_string(),
            request_approval: false,
            p2p_hello: true,
            visibility_cycle: None,
            pip_cycle: None,
            control: false,
            input_every: 2,
            test_clipboard: false,
            switch_screens: None,
            switch_every: 4,
            inject_fault: None,
            bruteforce_probes: 0,
            test_dual_http: false,
            tls: TlsArgs::default(),
            verify: VerificationArgs::default(),
            common: CommonArgs {
                preset: DevicePreset::Hd,
                res: None,
                cycle_res: Some("1280x720,720x1280".to_string()),
                rotate_every: 1,
                net_profile: NetProfile::WifiWeak,
                latency_ms: Some(15),
                jitter_ms: Some(10),
                bandwidth_kbps: Some(8_000),
                stall_prob: Some(0.05),
                stall_ms: Some(50),
                drop_ack_rate: None,
                reconnect_every: 0,
                seed: 67890,
                clients: 2,
                duration: 3,
                min_frames: 5,
                verify_decode: false,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: false,
                strict: true,
            },
        };

        let a0 = args.clone();
        let a1 = args.clone();
        let v0 = viewer_parsed.clone();
        let v1 = viewer_parsed.clone();
        let adm0 = admin_client.clone();
        let s0 = stop.clone();
        let s1 = stop.clone();
        let t0 = thread::spawn(move || run_web_client(0, &a0, &v0, Some(&adm0), s0));
        let t1 = thread::spawn(move || run_web_client(1, &a1, &v1, None, s1));

        let r0 = t0.join().unwrap().unwrap();
        let r1 = t1.join().unwrap().unwrap();
        stop.store(true, Ordering::SeqCst);
        drop(web_srv);

        assert!(r0.frames_received >= 3 && r1.frames_received >= 3);
        assert!(r0.init_segments >= 1 && r1.init_segments >= 1);
        assert!(r0.rotations_sent >= 1);
        assert!(
            r0.resolutions_seen.len() >= 2,
            "expected >=2 Web resolutions after rotation, got {:?}",
            r0.resolutions_seen
        );
        assert!(
            r0.integrity_errors.is_empty() && r1.integrity_errors.is_empty(),
            "unexpected web integrity errors: {:?} / {:?}",
            r0.integrity_errors,
            r1.integrity_errors
        );
    }

    #[test]
    fn tls_url_parser_and_prometheus_metrics_parser_work() {
        let u_https = parse_http_url("https://demo.example.com:8787/").unwrap();
        assert!(u_https.is_tls);
        assert_eq!(u_https.port, 8787);
        assert_eq!(u_https.origin, "https://demo.example.com:8787");
        let u_plain = u_https.with_plain_http();
        assert!(!u_plain.is_tls);
        assert_eq!(u_plain.origin, "http://demo.example.com:8787");

        let u_wss = parse_http_url("wss://host.local").unwrap();
        assert!(u_wss.is_tls);
        assert_eq!(u_wss.port, 443);

        let prom = "\
# HELP idis_web_viewers Active Web secondary-screen viewers.\n\
idis_web_viewers 0\n\
idis_ipad_sessions{transport=\"usb\"} 0\n\
idis_ipad_sessions{transport=\"wifi\"} 0\n\
idis_auth_attempts_total{listen_ip=\"127.0.0.1\",scope=\"viewer\",entry=\"login\",outcome=\"invalid_token\"} 3\n\
idis_auth_attempts_total{listen_ip=\"10.0.0.1\",scope=\"admin\",entry=\"login\",outcome=\"invalid_token\"} 2\n\
idis_auth_attempts_total{listen_ip=\"127.0.0.1\",scope=\"viewer\",entry=\"login\",outcome=\"success\"} 7\n";
        assert_eq!(parse_prometheus_metric_sum(prom, "idis_web_viewers"), Some(0.0));
        assert_eq!(parse_prometheus_metric_sum(prom, "idis_ipad_sessions"), Some(0.0));
        assert_eq!(
            parse_prometheus_metric_sum_filtered(
                prom,
                "idis_auth_attempts_total",
                Some("outcome=\"invalid_token\"")
            ),
            Some(5.0)
        );
        let met = evaluate_metrics_check(prom, true, true, true);
        assert!(met.assertion_errors.is_empty(), "{:?}", met.assertion_errors);
    }

    #[test]
    fn https_wss_tls_and_dual_http_fallback_e2e() {
        const TEST_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWegAwIBAgIUPt5Pg12GHKR6Tkx9Fdyd8ftnntQwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLVGVzdExvY2FsQ0EwIBcNMjYxMjA1MTU1ODM4WhgPMjEyNjEx\n\
MTExNTU4MzhaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABK2MdNXtrRM5CedMIyOMfmP3TEKa7v4TStVzTFQLugbG8O7kmPBz\n\
S0f98ZJ4mqD6uHV3grNhrokNaoC6ezLo+bqjgZIwgY8wDAYDVR0TAQH/BAIwADAO\n\
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJ\n\
bG9jYWxob3N0hwR/AAABMB0GA1UdDgQWBBS4EbdCLW2yTDzI6u5lc7rGsNCMtzAf\n\
BgNVHSMEGDAWgBS6tICgNeYwtmt452rOsU2q2Efl4TAKBggqhkjOPQQDAgNIADBF\n\
AiEAhwVIIZdasaICzhy0zy+93/0FTl6wZEF7w22qDwQl010CIDRy4tC7dM8D5pXM\n\
Id0Q5NbtTIGRq486W63kW9bu0Ch6\n\
-----END CERTIFICATE-----\n";
        const TEST_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3yHPuizbj9S1IvWG\n\
PrtoNr2AMD4NSghH6GQd8PYOciChRANCAAStjHTV7a0TOQnnTCMjjH5j90xCmu7+\n\
E0rVc0xUC7oGxvDu5Jjwc0tH/fGSeJqg+rh1d4KzYa6JDWqAunsy6Pm6\n\
-----END PRIVATE KEY-----\n";

        let mut cfg = sim_test_config();
        cfg.tls_allow_http = true;
        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend));
        let stop = Arc::new(AtomicBool::new(false));
        let tls_rt = idis::web::tls::load_tls_from_pem_bytes(
            TEST_CERT_PEM,
            TEST_KEY_PEM,
            "self-signed-test",
            Some("localhost".to_string()),
        )
        .unwrap();
        let web_srv = idis::web::start_web_server_with_options(
            "127.0.0.1:0",
            Some("tls-adm-42".to_string()),
            cfg.web_view_token.clone(),
            registry,
            LogBuffer::new(),
            stop.clone(),
            None,
            Some(tls_rt),
        )
        .unwrap();

        let tls_args = TlsArgs {
            insecure_tls: true,
            ca_cert: None,
        };
        let admin_base = format!("https://127.0.0.1:{}", web_srv.addr.port());
        let admin_parsed = parse_http_url(&admin_base).unwrap();
        let fallback_status = probe_dual_http_fallback(&admin_parsed).unwrap();
        assert_eq!(fallback_status, 200, "dual HTTP fallback should answer 200 when tls_allow_http=true");

        let admin_client =
            AdminClient::connect(&admin_base, Some("tls-adm-42"), tls_args.clone()).unwrap();
        let viewer_raw = admin_client.discover_viewer_url().unwrap();
        assert!(viewer_raw.starts_with("https://"), "expected https viewer URL, got {viewer_raw}");
        let viewer_url = parse_http_url(&viewer_raw).unwrap();

        let args = WebArgs {
            viewer_url: Some(viewer_raw),
            admin_url: admin_base,
            admin_token: Some("tls-adm-42".to_string()),
            token: "sim-pass-2026".to_string(),
            request_approval: false,
            p2p_hello: false,
            visibility_cycle: None,
            pip_cycle: None,
            control: true,
            input_every: 1,
            test_clipboard: false,
            switch_screens: None,
            switch_every: 0,
            inject_fault: None,
            bruteforce_probes: 0,
            test_dual_http: true,
            tls: tls_args,
            verify: VerificationArgs {
                check_diagnostics: false,
                forbid_tuning: None,
                expect_tuning: None,
                check_metrics: true,
            },
            common: CommonArgs {
                preset: DevicePreset::Hd,
                res: None,
                cycle_res: None,
                rotate_every: 0,
                net_profile: NetProfile::Lan,
                latency_ms: None,
                jitter_ms: None,
                bandwidth_kbps: None,
                stall_prob: None,
                stall_ms: None,
                drop_ack_rate: None,
                reconnect_every: 0,
                seed: 2027,
                clients: 1,
                duration: 2,
                min_frames: 3,
                verify_decode: false,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: false,
                strict: true,
            },
        };

        let summary = run_web_client(0, &args, &viewer_url, Some(&admin_client), stop.clone()).unwrap();
        let (_diag, met) = run_post_checks(Some(&admin_client), &args.verify, true, false, false);
        stop.store(true, Ordering::SeqCst);
        drop(web_srv);

        assert!(summary.frames_received >= 3, "expected >=3 frames over WSS");
        assert!(summary.control_inputs_sent >= 1, "expected control input over WSS");
        assert!(summary.integrity_errors.is_empty(), "{:?}", summary.integrity_errors);
        let met = met.expect("metrics over HTTPS");
        assert_eq!(met.active_web_viewers, Some(0.0));
        assert!(met.assertion_errors.is_empty(), "{:?}", met.assertion_errors);
    }

    #[test]
    fn usb_peertalk_simulator_handles_decode_delay_and_edge_gestures_e2e() {
        let cfg = sim_test_config();
        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg, backend));
        let stop = Arc::new(AtomicBool::new(false));
        let (usb_port, srv_h) =
            spawn_loopback_usb_peertalk_server(registry.clone(), stop.clone()).unwrap();

        let args = IpadArgs {
            transport: IpadTransport::Usb,
            host: "127.0.0.1".to_string(),
            port: usb_port,
            admin_url: None,
            admin_token: None,
            proto: 5,
            uid: "sim-usb-e2e".to_string(),
            name: Some("Sim USB PeerTalk".to_string()),
            ios_version: "12.5.8".to_string(),
            send_touch_every: 1,
            edge_gesture_every: 1,
            edge_gesture_slot: SimEdgeSlot::Rt,
            decode_delay_ms: 25,
            pause_cycle: None,
            ping_every: 1,
            tls: TlsArgs::default(),
            verify: VerificationArgs::default(),
            common: CommonArgs {
                preset: DevicePreset::IpadAir,
                res: Some("1280x720".to_string()),
                cycle_res: None,
                rotate_every: 0,
                net_profile: NetProfile::Lan,
                latency_ms: None,
                jitter_ms: None,
                bandwidth_kbps: None,
                stall_prob: None,
                stall_ms: None,
                drop_ack_rate: None,
                reconnect_every: 0,
                seed: 2026,
                clients: 1,
                duration: 3,
                min_frames: 3,
                verify_decode: false,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: false,
                strict: true,
            },
        };

        let summary = run_ipad_client(0, &args, stop.clone()).unwrap();
        stop.store(true, Ordering::SeqCst);
        let _ = srv_h.join();

        assert_eq!(summary.mode, "usb");
        assert!(summary.frames_received >= 3, "got {}", summary.frames_received);
        assert!(summary.edge_gestures_sent >= 1);
        assert!(summary.integrity_errors.is_empty(), "{:?}", summary.integrity_errors);
    }

    #[test]
    fn web_control_screen_switch_pip_fault_bruteforce_and_diagnostics_e2e() {
        let cfg = sim_test_config();
        let backend = Arc::new(MockBackend::new());
        let registry = Arc::new(SessionRegistry::new(cfg.clone(), backend));
        let stop = Arc::new(AtomicBool::new(false));
        let web_srv = start_web_server(
            "127.0.0.1:0",
            Some("adm-secret-42".to_string()),
            cfg.web_view_token.clone(),
            registry,
            LogBuffer::new(),
            stop.clone(),
        )
        .unwrap();

        let admin_base = format!("http://{}", web_srv.addr);
        let admin_client =
            AdminClient::connect(&admin_base, Some("adm-secret-42"), TlsArgs::default()).unwrap();
        let viewer_raw = admin_client.discover_viewer_url().unwrap();
        let viewer_url = parse_http_url(&viewer_raw).unwrap();

        let args = WebArgs {
            viewer_url: Some(viewer_raw),
            admin_url: admin_base,
            admin_token: Some("adm-secret-42".to_string()),
            token: "sim-pass-2026".to_string(),
            request_approval: false,
            p2p_hello: false,
            visibility_cycle: None,
            pip_cycle: Some("1:1".to_string()),
            control: true,
            input_every: 1,
            test_clipboard: true,
            switch_screens: Some("main,web".to_string()),
            switch_every: 1,
            inject_fault: Some("tab_crash".to_string()),
            bruteforce_probes: 2,
            test_dual_http: false,
            tls: TlsArgs::default(),
            verify: VerificationArgs {
                check_diagnostics: true,
                forbid_tuning: Some("client_decode_slow".to_string()),
                expect_tuning: Some("browser_decode_pressure".to_string()),
                check_metrics: true,
            },
            common: CommonArgs {
                preset: DevicePreset::Hd,
                res: None,
                cycle_res: None,
                rotate_every: 0,
                net_profile: NetProfile::Lan,
                latency_ms: None,
                jitter_ms: None,
                bandwidth_kbps: None,
                stall_prob: None,
                stall_ms: None,
                drop_ack_rate: None,
                reconnect_every: 0,
                seed: 777,
                clients: 1,
                duration: 3,
                min_frames: 3,
                verify_decode: false,
                preview: false,
                ffmpeg_path: "ffmpeg".to_string(),
                ffplay_path: "ffplay".to_string(),
                json_summary: false,
                strict: true,
            },
        };

        let summary = run_web_client(0, &args, &viewer_url, Some(&admin_client), stop.clone()).unwrap();
        let (diag, met) = run_post_checks(Some(&admin_client), &args.verify, true, false, true);
        stop.store(true, Ordering::SeqCst);
        drop(web_srv);

        assert!(summary.frames_received >= 3);
        assert!(summary.control_inputs_sent >= 2, "expected control inputs sent");
        assert!(summary.screen_switches >= 1, "expected screen hot-switch");
        assert!(summary.pip_toggles >= 1, "expected PiP toggle");
        assert_eq!(summary.faults_injected, 1);
        assert!(summary.integrity_errors.is_empty(), "{:?}", summary.integrity_errors);

        let diag = diag.expect("diagnostics report");
        assert!(diag.assertion_errors.is_empty(), "diag errors: {:?}", diag.assertion_errors);
        let met = met.expect("metrics report");
        assert!(met.assertion_errors.is_empty(), "metrics errors: {:?}", met.assertion_errors);
    }

    #[test]
    fn soak_mode_self_host_completes_cleanly_with_zero_leaks() {
        let stop = Arc::new(AtomicBool::new(false));
        let args = SoakArgs {
            cycles: 2,
            active_secs: 2,
            pause_secs: 1,
            idle_secs: 1,
            self_host: true,
            admin_url: String::new(),
            admin_token: None,
            viewer_url: None,
            token: String::new(),
            control: true,
            switch_screens: Some("main,web".to_string()),
            pip_cycle: None,
            net_profile: NetProfile::Lan,
            verify_decode: false,
            seed: 9999,
            json_summary: true,
            tls: TlsArgs::default(),
            verify: VerificationArgs::default(),
        };
        let out = run_soak_mode(&args, stop).unwrap();
        assert_eq!(out.cycles_completed, 2);
        assert!(out.all_passed, "soak failed: {:?}", out.cycles);
    }
}
