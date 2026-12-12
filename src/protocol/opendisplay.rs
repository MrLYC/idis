//! Clean-room MIT implementation of the OpenDisplay wire protocol (`pv = 3`).
//!
//! Implemented solely from the published OpenDisplay wire specification (`PROTOCOL.md`):
//! - 4-byte big-endian length-prefixed framing on a single TCP connection (receiver listens on
//!   port 9000; sender dials over Wi-Fi/LAN or Apple `usbmuxd`).
//! - Isolated `pv <= 3` heuristic channel demux (control JSON `< 32768`, starts with `{`, no NUL)
//!   so future `pv 4` typed headers can swap in cleanly.
//! - Video framing with optional `{"cap":<ms>,"snd":<ms>}` telemetry prefix + 4-byte Annex-B
//!   start codes (`00 00 00 01`), SPS/PPS on H.264 IDR and VPS/SPS/PPS on HEVC IDR.
//! - `hello` (`panel` + legacy fallback + `videoCaps` + `cursorPort`), `welcome`, `streamConfig`,
//!   `ping`/`pong`, `touch`, `scroll`, `pencil`, `proximity`, `kf`, `cursor`, `cursorImg`,
//!   `cursorAck`, `stats`, `sleeping`, `closing`, and `updateRequired`.
//! - Optional UDP cursor side-channel state machine (port 9001 default, Wi-Fi/LAN only, monotonic
//!   sequence `s`, TCP mirroring until `cursorAck`, clean TCP fallback on timeout/error/USB).

use crate::protocol::VideoCodec;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default TCP port listened on by OpenDisplay receivers.
pub const OPENDISPLAY_DEFAULT_PORT: u16 = 9000;
/// Default UDP port used by OpenDisplay receivers for the cursor side channel (`TCP + 1`).
pub const OPENDISPLAY_UDP_CURSOR_DEFAULT_PORT: u16 = 9001;
/// Bonjour / mDNS service type advertised by OpenDisplay receivers.
pub const OPENDISPLAY_SERVICE_TYPE: &str = "_opensidecar._tcp.local.";
/// Protocol version implemented by this sender.
pub const OPENDISPLAY_PROTOCOL_VERSION: u32 = 3;
/// Oldest receiver `pv` supported by this sender (`welcome.min`).
pub const OPENDISPLAY_MIN_RECEIVER_PV: u32 = 1;
/// Maximum allowed receiver-to-sender frame payload size (`2^20 - 1`, spec section 3).
pub const MAX_RECEIVER_FRAME_BYTES: usize = (1 << 20) - 1;
/// Maximum allowed sender-to-receiver JSON control frame payload size (`< 32768`, spec section 4).
pub const MAX_SENDER_CONTROL_BYTES: usize = 32_767;
/// Maximum pre-base64 PNG cursor sprite size (`<= 24000` bytes so base64 JSON stays `< 32768`).
pub const MAX_CURSOR_PNG_BYTES: usize = 24_000;
/// H.264 High@L5.2 safe default max raster width for 5K 16:9 panels (spec section 6.5).
pub const H264_L52_MAX_WIDTH: u32 = 4096;
/// H.264 High@L5.2 safe default max raster height for 5K 16:9 panels (spec section 6.5).
pub const H264_L52_MAX_HEIGHT: u32 = 2304;
/// H.264 High@L5.2 safe FPS ceiling at 4096x2304.
pub const H264_L52_MAX_FPS_AT_4K: u32 = 55;
/// Maximum HEVC 5K raster width supported on Apple Silicon VideoToolbox.
pub const HEVC_5K_MAX_WIDTH: u32 = 5120;
/// Maximum HEVC 5K raster height supported on Apple Silicon VideoToolbox.
pub const HEVC_5K_MAX_HEIGHT: u32 = 2880;
/// Default UDP cursor probe confirmation deadline before falling back to TCP-only.
pub const UDP_CURSOR_ACK_TIMEOUT: Duration = Duration::from_secs(3);

/// Current wall-clock timestamp in milliseconds since Unix epoch (used for `pong.mt` and telemetry).
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Isolated `pv <= 3` channel demux predicate (spec section 4).
///
/// A sender-to-receiver payload is classified as a JSON control frame iff:
/// 1. `payload.len() < 32768`,
/// 2. `payload.first() == Some(&b'{')`, and
/// 3. `!payload.contains(&0)`.
#[inline]
pub fn is_control_frame_pv3(payload: &[u8]) -> bool {
    !payload.is_empty()
        && payload.len() <= MAX_SENDER_CONTROL_BYTES
        && payload[0] == b'{'
        && !payload.contains(&0)
}

/// Write a 4-byte big-endian length-prefixed payload using vectored I/O.
pub fn write_length_prefixed_parts<W: Write>(writer: &mut W, parts: &[&[u8]]) -> Result<()> {
    let total_len: usize = parts.iter().map(|p| p.len()).sum();
    let total_u32 = u32::try_from(total_len)
        .map_err(|_| anyhow!("OpenDisplay frame payload exceeds u32::MAX"))?;
    let hdr = total_u32.to_be_bytes();
    let mut slices: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    slices.push(&hdr);
    for p in parts {
        if !p.is_empty() {
            slices.push(p);
        }
    }
    crate::protocol::framing::write_all_vectored(writer, &slices)
}

/// Validate and write a sender-to-receiver JSON control frame.
pub fn write_control_frame<W: Write>(writer: &mut W, json_bytes: &[u8]) -> Result<()> {
    if !is_control_frame_pv3(json_bytes) {
        bail!(
            "OpenDisplay control frame violated pv3 demux invariants (len={}, starts_brace={}, has_nul={})",
            json_bytes.len(),
            json_bytes.first() == Some(&b'{'),
            json_bytes.contains(&0),
        );
    }
    write_length_prefixed_parts(writer, &[json_bytes])
        .context("failed to write OpenDisplay control frame")
}

/// Write a sender-to-receiver video access unit frame with optional telemetry prefix.
///
/// Ensures the resulting frame NEVER accidentally satisfies `is_control_frame_pv3` (well-formed
/// 4-byte Annex-B start codes `00 00 00 01` always contain NUL bytes).
pub fn write_video_frame<W: Write>(
    writer: &mut W,
    annex_b: &[u8],
    cap_ms: Option<u64>,
    snd_ms: Option<u64>,
) -> Result<()> {
    if annex_b.is_empty() {
        bail!("refusing to send empty OpenDisplay video frame");
    }
    if !annex_b.contains(&0) {
        bail!("OpenDisplay video frame missing 4-byte Annex-B start codes (no NUL byte)");
    }
    if let (Some(cap), Some(snd)) = (cap_ms, snd_ms) {
        let prefix = format!("{{\"cap\":{cap},\"snd\":{snd}}}");
        write_length_prefixed_parts(writer, &[prefix.as_bytes(), annex_b])
            .context("failed to write OpenDisplay video frame")
    } else {
        write_length_prefixed_parts(writer, &[annex_b])
            .context("failed to write OpenDisplay video frame")
    }
}

/// Read one length-prefixed frame from the receiver (`1..=MAX_RECEIVER_FRAME_BYTES`).
///
/// Returns:
/// - `Ok(None)` on clean EOF before reading the first byte.
/// - `Err(io::Error)` with `WouldBlock` / `TimedOut` ONLY if 0 bytes were read yet.
/// - Once >= 1 header byte arrives, finishes reading the full frame within `mid_frame_deadline`
///   so short socket read timeouts never desync framing.
pub fn read_receiver_frame<R: Read>(
    reader: &mut R,
    mid_frame_deadline: Duration,
) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    let first = loop {
        match reader.read(&mut hdr[0..1]) {
            Ok(0) => return Ok(None),
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let deadline = Instant::now() + mid_frame_deadline;
    let mut filled = first;
    while filled < 4 {
        if Instant::now() >= deadline {
            bail!("OpenDisplay mid-frame header read deadline exceeded");
        }
        match reader.read(&mut hdr[filled..]) {
            Ok(0) => bail!("unexpected EOF reading OpenDisplay 4-byte length header"),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_RECEIVER_FRAME_BYTES {
        bail!(
            "OpenDisplay receiver frame length {len} outside valid range 1..={MAX_RECEIVER_FRAME_BYTES}"
        );
    }
    let mut body = vec![0u8; len];
    let mut body_filled = 0usize;
    while body_filled < len {
        if Instant::now() >= deadline {
            bail!("OpenDisplay mid-frame payload read deadline exceeded");
        }
        match reader.read(&mut body[body_filled..]) {
            Ok(0) => bail!("unexpected EOF reading OpenDisplay frame body ({body_filled}/{len})"),
            Ok(n) => body_filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Some(body))
}

// ==================== Receiver -> Sender Messages ====================

/// Validated `hello.panel` object (spec section 6.7).
#[derive(Debug, Clone, PartialEq)]
pub struct PanelFacts {
    pub pixels_wide: u32,
    pub pixels_high: u32,
    pub scale: f64,
    pub points_wide: Option<u32>,
    pub points_high: Option<u32>,
}

/// One codec capability envelope from `hello.videoCaps` (spec section 6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoCap {
    pub codec: VideoCodec,
    pub max_width: Option<u32>,
    pub max_height: Option<u32>,
    pub max_frame_rate: Option<u32>,
    pub max_pixels_per_second: Option<u64>,
}

/// Parsed receiver `hello` message (spec section 6.1, 6.3, 6.5, 6.7).
#[derive(Debug, Clone, PartialEq)]
pub struct ReceiverHello {
    pub pixels_wide: u32,
    pub pixels_high: u32,
    pub scale: f64,
    pub panel: Option<PanelFacts>,
    pub device: Option<String>,
    pub id: Option<String>,
    pub pv: u32,
    pub cursor_port: Option<u16>,
    pub addrs: Vec<String>,
    pub max_encode_wide: Option<u32>,
    pub max_encode_high: Option<u32>,
    pub display_max_frame_rate: Option<u32>,
    pub video_caps: Vec<VideoCap>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchPhase {
    Began,
    Moved,
    Ended,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PencilPhase {
    Down,
    Move,
    Up,
    Hover,
}

/// Receiver-to-sender control message (spec section 6.1).
#[derive(Debug, Clone, PartialEq)]
pub enum ReceiverMessage {
    Hello(ReceiverHello),
    Ping {
        t: f64,
    },
    Touch {
        phase: TouchPhase,
        x: f64,
        y: f64,
        t: Option<f64>,
    },
    Scroll {
        dx: f64,
        dy: f64,
    },
    Pencil {
        phase: PencilPhase,
        x: f64,
        y: f64,
        pressure: f32,
        azimuth: f32,
        altitude: f32,
        rotation: f32,
        t: Option<f64>,
    },
    Proximity {
        entering: bool,
        x: f64,
        y: f64,
    },
    KeyframeRequest,
    CursorAck,
    Stats(Value),
    Sleeping,
    Closing,
    /// Unknown message `type` (MUST be ignored without error per section 6).
    Unknown(String),
}

fn json_u32(v: &Value) -> Option<u32> {
    if let Some(u) = v.as_u64() {
        u32::try_from(u).ok()
    } else if let Some(i) = v.as_i64() {
        u32::try_from(i).ok()
    } else if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u32::MAX as f64 {
            Some(f as u32)
        } else {
            None
        }
    } else {
        None
    }
}

fn json_u64(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        Some(u)
    } else if let Some(i) = v.as_i64() {
        u64::try_from(i).ok()
    } else if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (1u64 << 53) as f64 {
            Some(f as u64)
        } else {
            None
        }
    } else {
        None
    }
}

fn json_f64(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

/// Strictly validate `hello.panel` per section 6.7:
/// `pixelsWide/High` must be integers >= 2, `scale` finite > 0, and `pointsWide/High`
/// must be either both absent or both integers >= 2. Malformed `panel` returns `None`
/// without failing `hello`.
fn parse_panel_facts(v: &Value) -> Option<PanelFacts> {
    let obj = v.as_object()?;
    let pw = obj.get("pixelsWide").and_then(json_u32)?;
    let ph = obj.get("pixelsHigh").and_then(json_u32)?;
    let scale = obj.get("scale").and_then(json_f64)?;
    if pw < 2 || ph < 2 || scale <= 0.0 {
        return None;
    }
    let has_ptw = obj.contains_key("pointsWide") && !obj["pointsWide"].is_null();
    let has_pth = obj.contains_key("pointsHigh") && !obj["pointsHigh"].is_null();
    let (points_wide, points_high) = match (has_ptw, has_pth) {
        (false, false) => (None, None),
        (true, true) => {
            let ptw = obj.get("pointsWide").and_then(json_u32)?;
            let pth = obj.get("pointsHigh").and_then(json_u32)?;
            if ptw < 2 || pth < 2 {
                return None;
            }
            (Some(ptw), Some(pth))
        }
        _ => return None,
    };
    Some(PanelFacts {
        pixels_wide: pw,
        pixels_high: ph,
        scale,
        points_wide,
        points_high,
    })
}

fn parse_video_caps(v: &Value) -> Vec<VideoCap> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(codec_str) = obj.get("codec").and_then(Value::as_str) else {
            continue;
        };
        let Some(codec) = VideoCodec::from_token(codec_str) else {
            // Unknown codecs MUST be ignored (section 6.5).
            continue;
        };
        let max_width = obj.get("maxWidth").and_then(json_u32).filter(|&x| x >= 2);
        let max_height = obj.get("maxHeight").and_then(json_u32).filter(|&x| x >= 2);
        let max_frame_rate = obj
            .get("maxFrameRate")
            .and_then(json_u32)
            .filter(|&x| x >= 1);
        let max_pixels_per_second = obj
            .get("maxPixelsPerSecond")
            .and_then(json_u64)
            .filter(|&x| x >= 1);
        out.push(VideoCap {
            codec,
            max_width,
            max_height,
            max_frame_rate,
            max_pixels_per_second,
        });
    }
    out
}

/// Decode a receiver-to-sender JSON payload.
///
/// Per spec section 6:
/// - Unparseable JSON or missing `type` returns `Ok(None)` (MUST be ignored, not fatal).
/// - Unknown `type` returns `Ok(Some(ReceiverMessage::Unknown(t)))`.
/// - Unknown fields are ignored and missing optional fields are tolerated.
pub fn decode_receiver_message(bytes: &[u8]) -> Result<Option<ReceiverMessage>> {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(None);
    };
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    let Some(msg_type) = obj.get("type").and_then(Value::as_str) else {
        return Ok(None);
    };

    let msg = match msg_type {
        "hello" => {
            let panel = obj.get("panel").and_then(parse_panel_facts);
            let pixels_wide = obj
                .get("pixelsWide")
                .and_then(json_u32)
                .or_else(|| panel.as_ref().map(|p| p.pixels_wide))
                .unwrap_or(1920)
                .clamp(320, 8192);
            let pixels_high = obj
                .get("pixelsHigh")
                .and_then(json_u32)
                .or_else(|| panel.as_ref().map(|p| p.pixels_high))
                .unwrap_or(1080)
                .clamp(240, 8192);
            let scale = obj
                .get("scale")
                .and_then(json_f64)
                .filter(|&s| s > 0.0)
                .or_else(|| panel.as_ref().map(|p| p.scale))
                .unwrap_or(2.0);
            let pv = obj
                .get("pv")
                .and_then(json_u32)
                .filter(|&p| p >= 1)
                .unwrap_or(1);
            let cursor_port = obj
                .get("cursorPort")
                .and_then(json_u32)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0);
            let addrs = obj
                .get("addrs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let max_encode_wide = obj
                .get("maxEncodeWide")
                .and_then(json_u32)
                .filter(|&x| x >= 320);
            let max_encode_high = obj
                .get("maxEncodeHigh")
                .and_then(json_u32)
                .filter(|&x| x >= 240);
            let display_max_frame_rate = obj
                .get("displayMaxFrameRate")
                .and_then(json_u32)
                .filter(|&x| (1..=240).contains(&x));
            let video_caps = obj
                .get("videoCaps")
                .map(parse_video_caps)
                .unwrap_or_default();

            ReceiverMessage::Hello(ReceiverHello {
                pixels_wide,
                pixels_high,
                scale,
                panel,
                device: obj
                    .get("device")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                id: obj
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                pv,
                cursor_port,
                addrs,
                max_encode_wide,
                max_encode_high,
                display_max_frame_rate,
                video_caps,
            })
        }
        "ping" => {
            let Some(t) = obj.get("t").and_then(json_f64) else {
                return Ok(None);
            };
            ReceiverMessage::Ping { t }
        }
        "touch" => {
            let Some(phase_str) = obj.get("phase").and_then(Value::as_str) else {
                return Ok(None);
            };
            let phase = match phase_str {
                "began" => TouchPhase::Began,
                "moved" => TouchPhase::Moved,
                "ended" => TouchPhase::Ended,
                "cancelled" => TouchPhase::Cancelled,
                _ => return Ok(None),
            };
            let Some(x) = obj.get("x").and_then(json_f64) else {
                return Ok(None);
            };
            let Some(y) = obj.get("y").and_then(json_f64) else {
                return Ok(None);
            };
            let t = obj.get("t").and_then(json_f64);
            ReceiverMessage::Touch {
                phase,
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                t,
            }
        }
        "scroll" => {
            let Some(dx) = obj.get("dx").and_then(json_f64) else {
                return Ok(None);
            };
            let Some(dy) = obj.get("dy").and_then(json_f64) else {
                return Ok(None);
            };
            ReceiverMessage::Scroll { dx, dy }
        }
        "pencil" => {
            let Some(phase_str) = obj.get("phase").and_then(Value::as_str) else {
                return Ok(None);
            };
            let phase = match phase_str {
                "down" => PencilPhase::Down,
                "move" => PencilPhase::Move,
                "up" => PencilPhase::Up,
                "hover" => PencilPhase::Hover,
                _ => return Ok(None),
            };
            let Some(x) = obj.get("x").and_then(json_f64) else {
                return Ok(None);
            };
            let Some(y) = obj.get("y").and_then(json_f64) else {
                return Ok(None);
            };
            let pressure = obj
                .get("pressure")
                .and_then(json_f64)
                .unwrap_or(0.0)
                .clamp(0.0, 1.0) as f32;
            let azimuth = obj.get("azimuth").and_then(json_f64).unwrap_or(0.0) as f32;
            let altitude = obj
                .get("altitude")
                .and_then(json_f64)
                .unwrap_or(std::f64::consts::FRAC_PI_2)
                .clamp(0.0, std::f64::consts::FRAC_PI_2) as f32;
            let rotation = obj.get("rotation").and_then(json_f64).unwrap_or(0.0) as f32;
            let t = obj.get("t").and_then(json_f64);
            ReceiverMessage::Pencil {
                phase,
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                pressure,
                azimuth,
                altitude,
                rotation,
                t,
            }
        }
        "proximity" => {
            let Some(entering) = obj.get("entering").and_then(Value::as_bool) else {
                return Ok(None);
            };
            let x = obj
                .get("x")
                .and_then(json_f64)
                .unwrap_or(0.5)
                .clamp(0.0, 1.0);
            let y = obj
                .get("y")
                .and_then(json_f64)
                .unwrap_or(0.5)
                .clamp(0.0, 1.0);
            ReceiverMessage::Proximity { entering, x, y }
        }
        "kf" => ReceiverMessage::KeyframeRequest,
        "cursorAck" => ReceiverMessage::CursorAck,
        "stats" => ReceiverMessage::Stats(val),
        "sleeping" => ReceiverMessage::Sleeping,
        "closing" => ReceiverMessage::Closing,
        other => ReceiverMessage::Unknown(other.to_string()),
    };

    Ok(Some(msg))
}

// ==================== Sender -> Receiver Messages ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WelcomeWire {
    #[serde(rename = "type")]
    msg_type: &'static str,
    pv: u32,
    min: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StreamConfigWire<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    codec: &'a str,
    width: u32,
    height: u32,
    #[serde(rename = "framesPerSecond")]
    frames_per_second: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PongWire {
    #[serde(rename = "type")]
    msg_type: &'static str,
    t: f64,
    mt: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SenderPingStats {
    #[serde(rename = "encDrops", skip_serializing_if = "Option::is_none")]
    pub enc_drops: Option<u64>,
    #[serde(rename = "netDrops", skip_serializing_if = "Option::is_none")]
    pub net_drops: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<u32>,
    #[serde(rename = "capFps", skip_serializing_if = "Option::is_none")]
    pub cap_fps: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
struct SenderPingWire<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    #[serde(flatten)]
    stats: &'a SenderPingStats,
}

#[derive(Debug, Clone, Serialize)]
struct CursorWire {
    #[serde(rename = "type")]
    msg_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<f64>,
    v: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    s: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct CursorImgWire {
    #[serde(rename = "type")]
    msg_type: &'static str,
    nw: f64,
    nh: f64,
    ax: f64,
    ay: f64,
    png: String,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateRequiredWire<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    target: &'a str,
    store: &'a str,
    message: &'a str,
}

pub fn encode_welcome(pv: u32, min: u32) -> Vec<u8> {
    serde_json::to_vec(&WelcomeWire {
        msg_type: "welcome",
        pv,
        min,
    })
    .expect("WelcomeWire serialization is infallible")
}

pub fn encode_stream_config(codec: VideoCodec, width: u32, height: u32, fps: u32) -> Vec<u8> {
    serde_json::to_vec(&StreamConfigWire {
        msg_type: "streamConfig",
        codec: codec.as_str(),
        width,
        height,
        frames_per_second: fps.max(1),
    })
    .expect("StreamConfigWire serialization is infallible")
}

pub fn encode_pong(t: f64, mt_ms: u64) -> Vec<u8> {
    serde_json::to_vec(&PongWire {
        msg_type: "pong",
        t,
        mt: mt_ms,
    })
    .expect("PongWire serialization is infallible")
}

pub fn encode_sender_ping(stats: &SenderPingStats) -> Vec<u8> {
    serde_json::to_vec(&SenderPingWire {
        msg_type: "ping",
        stats,
    })
    .expect("SenderPingWire serialization is infallible")
}

pub fn encode_cursor(x: Option<f64>, y: Option<f64>, visible: bool, seq: Option<u64>) -> Vec<u8> {
    let (cx, cy) = if visible {
        (
            x.map(|v| (v.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0),
            y.map(|v| (v.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0),
        )
    } else {
        (None, None)
    };
    serde_json::to_vec(&CursorWire {
        msg_type: "cursor",
        x: cx,
        y: cy,
        v: if visible { 1 } else { 0 },
        s: seq,
    })
    .expect("CursorWire serialization is infallible")
}

/// Encode `cursorImg`, enforcing the 24,000-byte pre-base64 PNG cap (spec section 4 & 6.2).
pub fn encode_cursor_img(nw: f64, nh: f64, ax: f64, ay: f64, png_bytes: &[u8]) -> Result<Vec<u8>> {
    if png_bytes.is_empty() || png_bytes.len() > MAX_CURSOR_PNG_BYTES {
        bail!(
            "cursorImg PNG size {} out of bounds (1..={MAX_CURSOR_PNG_BYTES})",
            png_bytes.len()
        );
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);
    let bytes = serde_json::to_vec(&CursorImgWire {
        msg_type: "cursorImg",
        nw: nw.clamp(0.001, 1.0),
        nh: nh.clamp(0.001, 1.0),
        ax: ax.clamp(0.0, 1.0),
        ay: ay.clamp(0.0, 1.0),
        png: b64,
    })
    .map_err(|e| anyhow!("cursorImg serialization failed: {e}"))?;
    if !is_control_frame_pv3(&bytes) {
        bail!(
            "cursorImg JSON frame ({} bytes) exceeded pv3 control limit",
            bytes.len()
        );
    }
    Ok(bytes)
}

pub fn encode_update_required(target: &str, store: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&UpdateRequiredWire {
        msg_type: "updateRequired",
        target,
        store,
        message,
    })
    .expect("UpdateRequiredWire serialization is infallible")
}

// ==================== Codec & Resolution Negotiation (Sections 6.5 & 6.7) ====================

/// Sender-side encoder capability and policy inputs for stream negotiation.
#[derive(Debug, Clone, Copy)]
pub struct StreamNegotiationPolicy {
    /// Whether this host can encode hardware HEVC (macOS VideoToolbox HEVC).
    pub sender_supports_hevc: bool,
    /// Whether the user/config allows HEVC when offered by the receiver.
    pub prefer_hevc: bool,
    /// True after a runtime HEVC encoder failure in the current session (locks session to H.264).
    pub hevc_failed_this_session: bool,
    /// Configured target FPS ceiling (e.g. 60).
    pub max_fps: u32,
    /// Configured max encoded pixel edge ceiling for H.264 (0 = auto/spec ceiling).
    pub h264_max_edge_override: u32,
}

impl Default for StreamNegotiationPolicy {
    fn default() -> Self {
        Self {
            sender_supports_hevc: false,
            prefer_hevc: true,
            hevc_failed_this_session: false,
            max_fps: 60,
            h264_max_edge_override: 0,
        }
    }
}

/// Output of OpenDisplay stream negotiation (spec sections 6.5 & 6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedStreamPlan {
    pub codec: VideoCodec,
    /// Logical desktop dimensions for virtual display creation.
    pub logical_width: u32,
    pub logical_height: u32,
    /// HiDPI backing scale (`1` or `2`).
    pub hidpi: u32,
    /// Encoded video raster width/height (announced in `streamConfig`).
    pub encode_width: u32,
    pub encode_height: u32,
    /// Encoded FPS ceiling (announced in `streamConfig`).
    pub fps: u32,
}

fn fit_within_box_even(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let mut tw = (w & !1).max(320);
    let mut th = (h & !1).max(240);
    let cw = (max_w & !1).max(320);
    let ch = (max_h & !1).max(240);
    if tw > cw {
        th = (((th as u64) * (cw as u64) + (tw as u64) / 2) / (tw as u64)) as u32;
        tw = cw;
    }
    if th > ch {
        tw = (((tw as u64) * (ch as u64) + (th as u64) / 2) / (th as u64)) as u32;
        th = ch;
    }
    tw = ((tw + 1) & !1).clamp(320, cw);
    th = ((th + 1) & !1).clamp(240, ch);
    (tw, th)
}

fn best_envelope_for_codec(
    caps: &[VideoCap],
    codec: VideoCodec,
    desired: (u32, u32, u32),
    sender_max: (u32, u32),
    legacy_ceiling: Option<(u32, u32)>,
) -> Option<(u32, u32, u32)> {
    let (desired_w, desired_h, desired_fps) = desired;
    let (sender_max_w, sender_max_h) = sender_max;
    let matching: Vec<&VideoCap> = caps.iter().filter(|c| c.codec == codec).collect();
    if matching.is_empty() {
        return None;
    }
    let mut best: Option<(u64, u32, u32, u32)> = None;
    for cap in matching {
        let mut mw = cap.max_width.unwrap_or(sender_max_w).min(sender_max_w);
        let mut mh = cap.max_height.unwrap_or(sender_max_h).min(sender_max_h);
        if let Some((lw, lh)) = legacy_ceiling {
            mw = mw.min(lw);
            mh = mh.min(lh);
        }
        let (mut ew, mut eh) = fit_within_box_even(desired_w, desired_h, mw, mh);
        let mut fps = cap
            .max_frame_rate
            .unwrap_or(desired_fps)
            .min(desired_fps)
            .clamp(15, 120);
        if let Some(max_pps) = cap.max_pixels_per_second {
            let pps = (ew as u64) * (eh as u64) * (fps as u64);
            if pps > max_pps {
                // First reduce FPS down to at least 30 if needed; if still over budget, scale down raster.
                let fps_fit = (max_pps / ((ew as u64) * (eh as u64)).max(1)) as u32;
                if fps_fit >= 30 {
                    fps = fps_fit.min(fps);
                } else {
                    fps = fps.min(30);
                    let target_px = (max_pps / (fps as u64).max(1)).max(320 * 240);
                    let cur_px = (ew as u64) * (eh as u64);
                    if cur_px > target_px {
                        let ratio = (target_px as f64 / cur_px as f64).sqrt();
                        let sw = ((ew as f64) * ratio).floor() as u32;
                        let sh = ((eh as f64) * ratio).floor() as u32;
                        let (nw, nh) = fit_within_box_even(sw, sh, mw, mh);
                        ew = nw;
                        eh = nh;
                    }
                }
            }
        }
        let score = (ew as u64) * (eh as u64) * (fps as u64);
        if best.is_none_or(|b| score > b.0) {
            best = Some((score, ew, eh, fps));
        }
    }
    best.map(|(_, w, h, f)| (w, h, f))
}

/// Negotiate codec, desktop geometry, and encoded raster from `hello` and sender policy.
///
/// Normative rules honored (spec sections 6.5 & 6.7):
/// - HEVC is selected ONLY when affirmatively advertised in `hello.videoCaps`, supported by the
///   sender, allowed by policy, and not previously failed in this session.
/// - Legacy `maxEncodeWide`/`maxEncodeHigh` bounds H.264 ONLY (never HEVC).
/// - H.264 enforces High@L5.2 safe bounds (`4096x2304`, `<= 55fps` at 4K+).
/// - Valid `hello.panel` supersedes deprecated `pixelsWide`/`pixelsHigh`/`scale`.
pub fn negotiate_stream_plan(
    hello: &ReceiverHello,
    policy: &StreamNegotiationPolicy,
) -> NegotiatedStreamPlan {
    let (panel_px_w, panel_px_h, hidpi, base_log_w, base_log_h) = if let Some(ref p) = hello.panel {
        let hi = if p.scale >= 1.5 { 2 } else { 1 };
        let (lw, lh) = match (p.points_wide, p.points_high) {
            (Some(ptw), Some(pth)) => (ptw, pth),
            _ if hi == 2 => ((p.pixels_wide / 2).max(320), (p.pixels_high / 2).max(240)),
            _ => (p.pixels_wide, p.pixels_high),
        };
        (p.pixels_wide, p.pixels_high, hi, lw, lh)
    } else {
        // Legacy hello: pixelsWide/High represent 2x desktop pixels.
        let hi = if hello.scale >= 1.5 { 2 } else { 1 };
        let lw = if hi == 2 {
            (hello.pixels_wide / 2).max(320)
        } else {
            hello.pixels_wide
        };
        let lh = if hi == 2 {
            (hello.pixels_high / 2).max(240)
        } else {
            hello.pixels_high
        };
        (hello.pixels_wide, hello.pixels_high, hi, lw, lh)
    };

    let display_max_fps = hello.display_max_frame_rate.unwrap_or(60).clamp(15, 120);
    let desired_fps = policy.max_fps.clamp(15, 120).min(display_max_fps);

    let can_use_hevc =
        policy.sender_supports_hevc && policy.prefer_hevc && !policy.hevc_failed_this_session;

    // 1. Try HEVC if affirmatively advertised in `videoCaps` and sender supports hardware HEVC.
    if can_use_hevc {
        let (sender_hevc_w, sender_hevc_h) = if panel_px_h > panel_px_w {
            (HEVC_5K_MAX_HEIGHT, HEVC_5K_MAX_WIDTH)
        } else {
            (HEVC_5K_MAX_WIDTH, HEVC_5K_MAX_HEIGHT)
        };
        if let Some((ew, eh, fps)) = best_envelope_for_codec(
            &hello.video_caps,
            VideoCodec::Hevc,
            (panel_px_w, panel_px_h, desired_fps),
            (sender_hevc_w, sender_hevc_h),
            None, // Legacy H.264 decode ceiling MUST NOT limit HEVC (section 6.5).
        ) {
            let (lw, lh) = shrink_logical_to_stream(base_log_w, base_log_h, ew, eh, hidpi);
            return NegotiatedStreamPlan {
                codec: VideoCodec::Hevc,
                logical_width: lw,
                logical_height: lh,
                hidpi,
                encode_width: ew,
                encode_height: eh,
                fps,
            };
        }
    }

    // 2. Fallback / default: H.264 (always supported implicitly even if videoCaps is empty).
    let (mut h264_max_w, mut h264_max_h) = if panel_px_h > panel_px_w {
        (H264_L52_MAX_HEIGHT, H264_L52_MAX_WIDTH)
    } else {
        (H264_L52_MAX_WIDTH, H264_L52_MAX_HEIGHT)
    };
    if policy.h264_max_edge_override >= 640 {
        let cap = policy.h264_max_edge_override & !1;
        h264_max_w = h264_max_w.min(cap);
        h264_max_h = h264_max_h.min(cap);
    }
    let legacy_ceiling = match (hello.max_encode_wide, hello.max_encode_high) {
        (Some(w), Some(h)) => Some((w, h)),
        (Some(w), None) => Some((w, h264_max_h)),
        (None, Some(h)) => Some((h264_max_w, h)),
        (None, None) => None,
    };

    let (ew, eh, mut fps) = best_envelope_for_codec(
        &hello.video_caps,
        VideoCodec::H264,
        (panel_px_w, panel_px_h, desired_fps),
        (h264_max_w, h264_max_h),
        legacy_ceiling,
    )
    .unwrap_or_else(|| {
        let (mw, mh) = match legacy_ceiling {
            Some((lw, lh)) => (h264_max_w.min(lw), h264_max_h.min(lh)),
            None => (h264_max_w, h264_max_h),
        };
        let (w, h) = fit_within_box_even(panel_px_w, panel_px_h, mw, mh);
        (w, h, desired_fps)
    });

    // Enforce H.264 High@L5.2 macroblock-rate ceiling for >= 4K rasters (spec section 6.5).
    if (ew as u64) * (eh as u64) >= (4096u64 * 2304u64) {
        fps = fps.min(H264_L52_MAX_FPS_AT_4K);
    }
    let (lw, lh) = shrink_logical_to_stream(base_log_w, base_log_h, ew, eh, hidpi);
    NegotiatedStreamPlan {
        codec: VideoCodec::H264,
        logical_width: lw,
        logical_height: lh,
        hidpi,
        encode_width: ew,
        encode_height: eh,
        fps,
    }
}

fn shrink_logical_to_stream(
    base_log_w: u32,
    base_log_h: u32,
    enc_w: u32,
    enc_h: u32,
    hidpi: u32,
) -> (u32, u32) {
    let scale = hidpi.max(1);
    let max_lw = (enc_w / scale).max(320) & !1;
    let max_lh = (enc_h / scale).max(240) & !1;
    fit_within_box_even(base_log_w, base_log_h, max_lw, max_lh)
}

// ==================== UDP Cursor Side-Channel State Machine (Section 6.3) ====================

/// Lifecycle state of the optional UDP cursor side channel (mirrored 1:1 in
/// `docs/tla/OpenDisplaySession.tla`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpCursorState {
    /// Disabled by config, USB transport, or receiver did not advertise `cursorPort`.
    Disabled,
    /// Sending cursor datagrams on UDP while mirroring the same sequence `s` on TCP
    /// until `cursorAck` arrives over TCP.
    Probing,
    /// `cursorAck` received; cursor position updates ride UDP only (`cursorImg` stays on TCP).
    Confirmed,
    /// Probe timed out without `cursorAck` or UDP socket errored; permanently on TCP for this flow.
    FallbackTcp,
}

impl UdpCursorState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Probing => "probing",
            Self::Confirmed => "confirmed",
            Self::FallbackTcp => "fallback_tcp",
        }
    }
}

/// Delivery routing decision returned by [`UdpCursorTracker::next_cursor_delivery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorDeliveryPlan {
    pub seq: u64,
    pub send_udp: bool,
    pub send_tcp: bool,
    pub state: UdpCursorState,
}

/// Pure state machine for the OpenDisplay UDP cursor side channel (spec section 6.3).
#[derive(Debug, Clone)]
pub struct UdpCursorTracker {
    is_usb: bool,
    enabled_by_policy: bool,
    state: UdpCursorState,
    udp_port: Option<u16>,
    probe_started_at: Option<Instant>,
    probe_sent_in_flow: bool,
    seq: u64,
}

impl UdpCursorTracker {
    pub fn new(is_usb: bool, enabled_by_policy: bool) -> Self {
        Self {
            is_usb,
            enabled_by_policy,
            state: UdpCursorState::Disabled,
            udp_port: None,
            probe_started_at: None,
            probe_sent_in_flow: false,
            seq: 0,
        }
    }

    pub fn state(&self) -> UdpCursorState {
        self.state
    }

    pub fn udp_port(&self) -> Option<u16> {
        self.udp_port
    }

    pub fn current_seq(&self) -> u64 {
        self.seq
    }

    /// Update state from `hello.cursorPort`.
    /// Returns `Some(port)` if the caller should bind/connect a UDP socket to `port`.
    pub fn on_hello_cursor_port(&mut self, port: Option<u16>, now: Instant) -> Option<u16> {
        if self.is_usb || !self.enabled_by_policy {
            self.state = UdpCursorState::Disabled;
            self.udp_port = None;
            self.probe_started_at = None;
            self.probe_sent_in_flow = false;
            return None;
        }
        match port {
            None => {
                // Receiver withdrew cursorPort offer.
                self.state = UdpCursorState::Disabled;
                self.udp_port = None;
                self.probe_started_at = None;
                self.probe_sent_in_flow = false;
                None
            }
            Some(p) => {
                if self.udp_port == Some(p)
                    && matches!(
                        self.state,
                        UdpCursorState::Probing | UdpCursorState::Confirmed
                    )
                {
                    return Some(p);
                }
                self.udp_port = Some(p);
                self.state = UdpCursorState::Probing;
                self.probe_started_at = Some(now);
                self.probe_sent_in_flow = false;
                Some(p)
            }
        }
    }

    /// Handle incoming `cursorAck` over TCP. Returns `true` if transitioning `Probing -> Confirmed`.
    /// Rejects stale ACKs arriving before at least one UDP datagram has been emitted in this probe flow.
    pub fn on_cursor_ack(&mut self) -> bool {
        if self.state == UdpCursorState::Probing && self.probe_sent_in_flow {
            self.state = UdpCursorState::Confirmed;
            self.probe_started_at = None;
            return true;
        }
        false
    }

    /// Handle UDP bind/send error; falls back cleanly to TCP. Returns `true` if state changed to fallback.
    pub fn on_udp_error(&mut self) -> bool {
        if matches!(
            self.state,
            UdpCursorState::Probing | UdpCursorState::Confirmed
        ) {
            self.state = UdpCursorState::FallbackTcp;
            self.probe_started_at = None;
            return true;
        }
        false
    }

    /// Check probe timeout. Returns `true` if `Probing` just timed out and fell back to TCP.
    pub fn check_probe_timeout(&mut self, now: Instant, timeout: Duration) -> bool {
        if self.state == UdpCursorState::Probing {
            if let Some(started) = self.probe_started_at {
                if now.saturating_duration_since(started) >= timeout {
                    self.state = UdpCursorState::FallbackTcp;
                    self.probe_started_at = None;
                    return true;
                }
            }
        }
        false
    }

    /// Allocate the next monotonic cursor sequence `s` (starting at 1) and decide UDP/TCP routing.
    pub fn next_cursor_delivery(&mut self, now: Instant) -> (CursorDeliveryPlan, bool) {
        let timed_out = self.check_probe_timeout(now, UDP_CURSOR_ACK_TIMEOUT);
        self.seq = self.seq.saturating_add(1);
        let (send_udp, send_tcp) = match self.state {
            UdpCursorState::Disabled | UdpCursorState::FallbackTcp => (false, true),
            UdpCursorState::Probing => {
                self.probe_sent_in_flow = true;
                (true, true)
            }
            UdpCursorState::Confirmed => (true, false),
        };
        (
            CursorDeliveryPlan {
                seq: self.seq,
                send_udp,
                send_tcp,
                state: self.state,
            },
            timed_out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn demux_pv3_rules_enforced() {
        assert!(is_control_frame_pv3(br#"{"type":"welcome","pv":3,"min":1}"#));
        assert!(!is_control_frame_pv3(&[]));
        assert!(!is_control_frame_pv3(&[0, 0, 0, 1, 0x67]));
        assert!(!is_control_frame_pv3(b"{\"cap\":1}\0\0\0\x01\x65"));
        let oversized = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_SENDER_CONTROL_BYTES));
        assert!(!is_control_frame_pv3(oversized.as_bytes()));
    }

    #[test]
    fn frame_roundtrip_and_receiver_size_limits() {
        let mut buf = Vec::new();
        let msg = encode_welcome(OPENDISPLAY_PROTOCOL_VERSION, OPENDISPLAY_MIN_RECEIVER_PV);
        write_control_frame(&mut buf, &msg).unwrap();
        let mut cur = Cursor::new(buf);
        let read = read_receiver_frame(&mut cur, Duration::from_secs(1))
            .unwrap()
            .unwrap();
        assert_eq!(read, msg);

        // Zero-length frame is a protocol error
        let mut zero = Cursor::new(vec![0u8, 0, 0, 0]);
        assert!(read_receiver_frame(&mut zero, Duration::from_secs(1)).is_err());

        // >= 2^20 frame is a protocol error
        let over = (1u32 << 20).to_be_bytes();
        let mut over_cur = Cursor::new(over.to_vec());
        assert!(read_receiver_frame(&mut over_cur, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn video_frame_includes_telemetry_prefix_and_rejects_control_like_payload() {
        let mut out = Vec::new();
        let annexb = [0u8, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e];
        write_video_frame(&mut out, &annexb, Some(1000), Some(1005)).unwrap();
        let payload = &out[4..];
        assert!(payload.starts_with(br#"{"cap":1000,"snd":1005}"#));
        assert!(!is_control_frame_pv3(payload));

        let mut bad = Vec::new();
        assert!(write_video_frame(&mut bad, b"{\"type\":\"fake\"}", None, None).is_err());
    }

    #[test]
    fn hello_panel_validation_and_malformed_panel_fallback() {
        let valid_json = br#"{
            "type": "hello",
            "pixelsWide": 2048,
            "pixelsHigh": 1536,
            "scale": 2,
            "pv": 3,
            "id": "dev-uuid-1",
            "device": "iPad",
            "cursorPort": 9001,
            "displayMaxFrameRate": 120,
            "panel": { "pixelsWide": 2732, "pixelsHigh": 2048, "scale": 2, "pointsWide": 1366, "pointsHigh": 1024 },
            "videoCaps": [
                { "codec": "h264", "maxWidth": 4096, "maxHeight": 2304, "maxFrameRate": 60 },
                { "codec": "hevc", "maxWidth": 5120, "maxHeight": 2880, "maxFrameRate": 60 },
                { "codec": "av99", "maxWidth": 9999 }
            ]
        }"#;
        let ReceiverMessage::Hello(h) = decode_receiver_message(valid_json).unwrap().unwrap()
        else {
            panic!("expected hello");
        };
        assert_eq!(h.pv, 3);
        assert_eq!(h.cursor_port, Some(9001));
        assert_eq!(h.video_caps.len(), 2);
        assert_eq!(h.panel.as_ref().unwrap().pixels_wide, 2732);

        // Malformed panel (pointsWide without pointsHigh) MUST be ignored as a whole without failing hello
        let malformed_panel = br#"{
            "type": "hello",
            "pixelsWide": 2048,
            "pixelsHigh": 1536,
            "scale": 2,
            "panel": { "pixelsWide": 2732, "pixelsHigh": 2048, "scale": 2, "pointsWide": 1366 }
        }"#;
        let ReceiverMessage::Hello(h2) =
            decode_receiver_message(malformed_panel).unwrap().unwrap()
        else {
            panic!("expected hello");
        };
        assert!(h2.panel.is_none());
        assert_eq!(h2.pixels_wide, 2048);
        assert_eq!(h2.pv, 1);
    }

    #[test]
    fn codec_negotiation_hevc_5k_and_legacy_h264_ceiling_isolation() {
        let hello = ReceiverHello {
            pixels_wide: 5120,
            pixels_high: 2880,
            scale: 2.0,
            panel: Some(PanelFacts {
                pixels_wide: 5120,
                pixels_high: 2880,
                scale: 2.0,
                points_wide: Some(2560),
                points_high: Some(1440),
            }),
            device: Some("Mac".into()),
            id: Some("mac-1".into()),
            pv: 3,
            cursor_port: Some(9001),
            addrs: vec![],
            max_encode_wide: Some(3840),
            max_encode_high: Some(2160),
            display_max_frame_rate: Some(60),
            video_caps: vec![
                VideoCap {
                    codec: VideoCodec::H264,
                    max_width: Some(4096),
                    max_height: Some(2304),
                    max_frame_rate: Some(60),
                    max_pixels_per_second: None,
                },
                VideoCap {
                    codec: VideoCodec::Hevc,
                    max_width: Some(5120),
                    max_height: Some(2880),
                    max_frame_rate: Some(60),
                    max_pixels_per_second: None,
                },
            ],
        };

        // Hardware HEVC available -> 5120x2880@60 (NOT bounded by legacy 3840x2160 ceiling)
        let hevc_plan = negotiate_stream_plan(
            &hello,
            &StreamNegotiationPolicy {
                sender_supports_hevc: true,
                prefer_hevc: true,
                hevc_failed_this_session: false,
                max_fps: 60,
                h264_max_edge_override: 0,
            },
        );
        assert_eq!(hevc_plan.codec, VideoCodec::Hevc);
        assert_eq!((hevc_plan.encode_width, hevc_plan.encode_height), (5120, 2880));
        assert_eq!(hevc_plan.fps, 60);

        // Runtime HEVC failure -> H.264 bounded by legacy maxEncodeWide/High (3840x2160)
        let h264_plan = negotiate_stream_plan(
            &hello,
            &StreamNegotiationPolicy {
                sender_supports_hevc: true,
                prefer_hevc: true,
                hevc_failed_this_session: true,
                max_fps: 60,
                h264_max_edge_override: 0,
            },
        );
        assert_eq!(h264_plan.codec, VideoCodec::H264);
        assert_eq!((h264_plan.encode_width, h264_plan.encode_height), (3840, 2160));
    }

    #[test]
    fn udp_cursor_state_machine_invariants() {
        let t0 = Instant::now();
        // USB must NEVER enter Probing or Confirmed
        let mut usb = UdpCursorTracker::new(true, true);
        assert_eq!(usb.on_hello_cursor_port(Some(9001), t0), None);
        assert_eq!(usb.state(), UdpCursorState::Disabled);
        let (p, _) = usb.next_cursor_delivery(t0);
        assert!(!p.send_udp && p.send_tcp && p.seq == 1);

        // Wi-Fi: Probing mirrors to both UDP & TCP until cursorAck
        let mut wifi = UdpCursorTracker::new(false, true);
        assert_eq!(wifi.on_hello_cursor_port(Some(9001), t0), Some(9001));
        let (p1, to1) = wifi.next_cursor_delivery(t0);
        assert!(!to1 && p1.send_udp && p1.send_tcp && p1.seq == 1);

        // cursorAck -> Confirmed (UDP only)
        assert!(wifi.on_cursor_ack());
        let (p2, _) = wifi.next_cursor_delivery(t0 + Duration::from_millis(20));
        assert!(p2.send_udp && !p2.send_tcp && p2.seq == 2);

        // Probe timeout without ack -> FallbackTcp
        let mut firewalled = UdpCursorTracker::new(false, true);
        firewalled.on_hello_cursor_port(Some(9001), t0);
        let (p3, to3) = firewalled.next_cursor_delivery(t0 + UDP_CURSOR_ACK_TIMEOUT);
        assert!(to3);
        assert_eq!(p3.state, UdpCursorState::FallbackTcp);
        assert!(!p3.send_udp && p3.send_tcp && p3.seq == 1);
    }

    #[test]
    fn unknown_and_malformed_control_messages_are_non_fatal() {
        assert!(decode_receiver_message(b"not json at all").unwrap().is_none());
        assert!(decode_receiver_message(br#"{"foo":123}"#).unwrap().is_none());
        assert_eq!(
            decode_receiver_message(br#"{"type":"futureFeature","x":1}"#)
                .unwrap()
                .unwrap(),
            ReceiverMessage::Unknown("futureFeature".to_string())
        );
    }

    #[test]
    fn cursor_img_enforces_24k_png_cap() {
        let small = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let encoded = encode_cursor_img(0.02, 0.03, 0.1, 0.1, &small).unwrap();
        assert!(is_control_frame_pv3(&encoded));

        let too_big = vec![0u8; MAX_CURSOR_PNG_BYTES + 1];
        assert!(encode_cursor_img(0.02, 0.03, 0.1, 0.1, &too_big).is_err());
    }
}
