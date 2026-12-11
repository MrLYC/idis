//! Code-derived log knowledge graph & causal self-check analyzer.
//!
//! Combines strong-typed runtime state probes (permissions, lock state, config corruption,
//! capture errors, ABR/P2P/input telemetry) with time-windowed log & structured debug-trace
//! pattern matching across 13 orthogonal fault domains and directed causal propagation edges.
//!
//! All output excerpts and pre-filled GitHub Issue reports are strictly scrubbed through
//! `crate::debug_trace` sanitizers to guarantee zero PII leakage.

use crate::debug_trace::{redact_bundle_network_text, sanitize_log_message};
use crate::log_events::LogCode;
use crate::web::LogEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const GITHUB_NEW_ISSUE_BASE: &str = "https://github.com/MrLYC/idis/issues/new";
const RECENT_WINDOW_SECS: u64 = 300;
const CRASH_RECENT_WINDOW_SECS: u64 = 7 * 24 * 3600;
const MAX_EVIDENCE_PER_NODE: usize = 6;
const MAX_ISSUE_BODY_CHARS: usize = 3600;

/// Canonical list of browser-side critical fault event names accepted by `/api/debug/event`
/// even when `--debug` is off so frontend MSE/PiP/JS crashes are captured automatically.
/// Guarded by `critical_browser_faults_bidirectional_parity_with_frontend` unit test.
pub const CRITICAL_BROWSER_FAULTS: &[&str] = &[
    "mse_unsupported",
    "codec_unsupported",
    "mse_error",
    "mse_stall",
    "sourcebuffer_error",
    "quota_exceeded",
    "pip_error",
    "pip_black_frame",
    "pip_close_failed",
    "ws_error",
    "js_error",
    "tab_crash",
    "p2p_ice_failed",
    "api_error",
];

pub fn is_critical_browser_fault(event_name: &str) -> bool {
    CRITICAL_BROWSER_FAULTS.contains(&event_name)
}

fn default_crash_kind() -> String {
    "rust_panic".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashRecord {
    pub ts: u64,
    #[serde(default = "default_crash_kind")]
    pub kind: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub location: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backtrace: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientDiagnosticEvent {
    #[serde(default)]
    pub ts_ms: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub detail: String,
}

/// Default local path for privacy-sanitized panic crash record (`~/.config/idis-last-crash.log`).
pub fn default_crash_log_path() -> PathBuf {
    crate::user_config::default_config_path()
        .as_deref()
        .and_then(|p| crash_log_path_for(Some(p)))
        .unwrap_or_else(|| std::env::temp_dir().join("idis-last-crash.log"))
}

/// Resolve crash log path alongside the active `idis.yaml` config file (returns `None` in memory-only mode).
pub fn crash_log_path_for(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join("idis-last-crash.log"))
}

/// Resolve sibling timestamp watermark file used to dismiss macOS `.ips` native crash alerts
/// without deleting Apple's system files under `~/Library/Logs/DiagnosticReports/`.
fn crash_dismissed_ts_path(crash_log_path: &Path) -> Option<PathBuf> {
    crash_log_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join("idis-crash-dismissed.ts"))
}

fn read_crash_dismissed_ts(crash_log_path: &Path) -> u64 {
    crash_dismissed_ts_path(crash_log_path)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Parse & scrub a Rust `std::backtrace::Backtrace` display string into at most 20 concise,
/// PII-free stack frames, skipping panic-hook / `std::backtrace` / `panicking` boilerplate.
pub fn parse_scrubbed_rust_backtrace(raw: &str) -> Vec<String> {
    const MAX_FRAMES: usize = 20;
    let mut frames: Vec<String> = Vec::new();
    let mut current_sym: Option<String> = None;

    let flush_frame = |sym_opt: &mut Option<String>, loc: Option<&str>, out: &mut Vec<String>| {
        let Some(sym) = sym_opt.take() else {
            return;
        };
        if out.len() >= MAX_FRAMES {
            return;
        }
        let lower = sym.to_ascii_lowercase();
        let is_boilerplate = lower.contains("std::backtrace::backtrace")
            || lower.contains("install_panic_hook")
            || lower.contains("write_crash_record")
            || lower.contains("parse_scrubbed_rust_backtrace")
            || lower.contains("rust_begin_unwind")
            || lower.contains("std::panicking::")
            || lower.contains("core::panicking::")
            || lower.contains("__rust_start_panic");
        if is_boilerplate && out.is_empty() {
            return;
        }
        let combined = match loc {
            Some(l) if !l.is_empty() => format!("{sym} @ {l}"),
            _ => sym,
        };
        out.push(truncate_chars(&scrub_text(&combined), 150));
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("at ") {
            flush_frame(&mut current_sym, Some(rest.trim()), &mut frames);
            continue;
        }
        // Standard Rust backtrace frame header: `   3: idis::session::...`
        if let Some((num_part, sym_part)) = trimmed.split_once(':') {
            if !num_part.is_empty() && num_part.bytes().all(|b| b.is_ascii_digit()) {
                flush_frame(&mut current_sym, None, &mut frames);
                let sym = sym_part.trim();
                if !sym.is_empty() {
                    current_sym = Some(sym.to_string());
                }
            }
        }
    }
    flush_frame(&mut current_sym, None, &mut frames);
    frames
}

pub fn write_crash_record_to(path: &Path, location: &str, message: &str) {
    write_crash_record_with_backtrace(path, location, message, &[]);
}

pub fn write_crash_record_with_backtrace(
    path: &Path,
    location: &str,
    message: &str,
    backtrace: &[String],
) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rec = CrashRecord {
        ts,
        kind: "rust_panic".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        location: truncate_chars(&scrub_text(location), 160),
        message: truncate_chars(&scrub_text(message), 400),
        backtrace: backtrace
            .iter()
            .take(20)
            .map(|f| truncate_chars(&scrub_text(f), 150))
            .collect(),
        signal: None,
    };
    let Ok(json) = serde_json::to_string_pretty(&rec) else {
        return;
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
        {
            let _ = f.write_all(json.as_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(path, json);
    }
}

/// Install a local-only, privacy-sanitized panic hook capturing location, message, and scrubbed
/// stack trace into `~/.config/idis-last-crash.log`.
pub fn install_panic_hook(path: PathBuf) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let bt_raw = std::backtrace::Backtrace::force_capture().to_string();
        let frames = parse_scrubbed_rust_backtrace(&bt_raw);
        write_crash_record_with_backtrace(&path, &loc, &msg, &frames);
        prev(info);
    }));
}

pub fn read_last_crash_record(path: &Path) -> Option<CrashRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    let rec: CrashRecord = serde_json::from_str(&raw).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if rec.ts > 0 && now.saturating_sub(rec.ts) > CRASH_RECENT_WINDOW_SECS {
        return None;
    }
    Some(rec)
}

/// Parse a macOS `.ips` JSON crash report (two-part format: header line + JSON payload) for `idis`.
/// Returns `None` if the report does not belong to `idis` or cannot be parsed cleanly.
pub fn parse_macos_ips_report(raw: &str, file_ts: u64) -> Option<CrashRecord> {
    // `.ips` files start with a 1-line JSON header followed by the main JSON crash payload.
    let (header_line, body_str) = raw.split_once('\n')?;
    let header: Value = serde_json::from_str(header_line.trim()).ok()?;
    let body: Value = serde_json::from_str(body_str.trim()).ok()?;

    let proc_name = body
        .get("procName")
        .and_then(Value::as_str)
        .or_else(|| header.get("app_name").and_then(Value::as_str))?;
    if !proc_name.eq_ignore_ascii_case("idis") {
        return None;
    }

    let exc = body.get("exception");
    let exc_type = exc
        .and_then(|e| e.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("NATIVE_CRASH");
    let exc_signal = exc.and_then(|e| e.get("signal")).and_then(Value::as_str);
    let exc_subtype = exc.and_then(|e| e.get("subtype")).and_then(Value::as_str);
    let signal_str = match exc_signal {
        Some(sig) if !sig.is_empty() && sig != exc_type => format!("{exc_type} ({sig})"),
        _ => exc_type.to_string(),
    };

    let used_images = body.get("usedImages").and_then(Value::as_array);
    let image_name_at = |idx: usize| -> String {
        used_images
            .and_then(|imgs| imgs.get(idx))
            .and_then(|img| {
                img.get("name").and_then(Value::as_str).or_else(|| {
                    img.get("path")
                        .and_then(Value::as_str)
                        .and_then(|p| p.rsplit('/').next())
                })
            })
            .unwrap_or("unknown")
            .to_string()
    };

    let faulting_idx = body
        .get("faultingThread")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let threads = body.get("threads").and_then(Value::as_array);
    let faulting_thread = threads
        .and_then(|ts| ts.get(faulting_idx))
        .or_else(|| {
            threads.and_then(|ts| {
                ts.iter()
                    .find(|t| t.get("triggered").and_then(Value::as_bool) == Some(true))
            })
        });

    let mut backtrace = Vec::new();
    let mut best_location: Option<String> = None;
    if let Some(frames) = faulting_thread
        .and_then(|t| t.get("frames"))
        .and_then(Value::as_array)
    {
        for (idx, fr) in frames.iter().take(15).enumerate() {
            let img = fr
                .get("imageIndex")
                .and_then(Value::as_u64)
                .map(|i| image_name_at(i as usize))
                .unwrap_or_else(|| "unknown".to_string());
            let sym = fr.get("symbol").and_then(Value::as_str);
            let sym_loc = fr.get("symbolLocation").and_then(Value::as_u64);
            let img_off = fr.get("imageOffset").and_then(Value::as_u64).unwrap_or(0);
            let desc = match (sym, sym_loc) {
                (Some(s), Some(off)) => format!("{img}::{s}+{off}"),
                (Some(s), None) => format!("{img}::{s}"),
                (None, _) => format!("{img}+0x{img_off:x}"),
            };
            let clean_desc = truncate_chars(&scrub_text(&desc), 140);
            if best_location.is_none()
                && !img.starts_with("libsystem_")
                && !img.starts_with("libobjc")
                && !img.starts_with("dyld")
            {
                best_location = Some(clean_desc.clone());
            }
            backtrace.push(format!("#{idx:02} {clean_desc}"));
        }
    }
    let location = best_location
        .or_else(|| backtrace.first().cloned())
        .unwrap_or_else(|| signal_str.clone());

    let mut msg_parts: Vec<String> = Vec::new();
    if let Some(sub) = exc_subtype.filter(|s| !s.trim().is_empty()) {
        msg_parts.push(sub.trim().to_string());
    }
    if let Some(reasons) = body
        .get("termination")
        .and_then(|t| t.get("reasons"))
        .and_then(Value::as_array)
    {
        for r in reasons.iter().take(2) {
            if let Some(s) = r.as_str().filter(|x| !x.trim().is_empty()) {
                msg_parts.push(s.trim().to_string());
            }
        }
    }
    if let Some(asi_obj) = body.get("asi").and_then(Value::as_object) {
        for (_k, v) in asi_obj.iter().take(2) {
            if let Some(arr) = v.as_array() {
                if let Some(s) = arr.first().and_then(Value::as_str).filter(|x| !x.trim().is_empty()) {
                    msg_parts.push(s.trim().to_string());
                }
            }
        }
    }
    let raw_msg = if msg_parts.is_empty() {
        format!("macOS 原生进程崩溃 ({signal_str})")
    } else {
        msg_parts.join(" | ")
    };

    let version = body
        .get("app_version")
        .and_then(Value::as_str)
        .or_else(|| header.get("app_version").and_then(Value::as_str))
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string();
    let arch = body
        .get("cpuType")
        .and_then(Value::as_str)
        .unwrap_or(std::env::consts::ARCH)
        .to_string();

    Some(CrashRecord {
        ts: file_ts,
        kind: "macos_ips".to_string(),
        version,
        os: "macos".to_string(),
        arch,
        location: truncate_chars(&scrub_text(&location), 160),
        message: truncate_chars(&scrub_text(&raw_msg), 400),
        backtrace,
        signal: Some(truncate_chars(&scrub_text(&signal_str), 80)),
    })
}

/// Scan a macOS `DiagnosticReports` directory for the newest recent `idis-*.ips` crash report
/// whose modification timestamp is strictly newer than `dismissed_ts`.
pub fn scan_macos_ips_reports_in(dir: &Path, now_secs: u64, dismissed_ts: u64) -> Option<CrashRecord> {
    const MAX_IPS_BYTES: u64 = 4 * 1024 * 1024;
    let entries = std::fs::read_dir(dir).ok()?;
    let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        if !(lower.starts_with("idis-") || lower.starts_with("idis_")) || !lower.ends_with(".ips") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_IPS_BYTES {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if mtime <= dismissed_ts {
            continue;
        }
        if now_secs > 0 && now_secs.saturating_sub(mtime) > CRASH_RECENT_WINDOW_SECS {
            continue;
        }
        candidates.push((mtime, path));
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (mtime, path) in candidates.into_iter().take(5) {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Some(rec) = parse_macos_ips_report(&raw, mtime) {
                return Some(rec);
            }
        }
    }
    None
}

/// Load the newest recent crash record across `~/.config/idis-last-crash.log` (Rust panic) and,
/// on macOS (outside mock mode), `~/Library/Logs/DiagnosticReports/idis-*.ips` (native C/ObjC crashes).
pub fn load_latest_crash_record(config_path: Option<&Path>, include_macos_ips: bool) -> Option<CrashRecord> {
    let crash_path = crash_log_path_for(config_path)?;
    let panic_rec = read_last_crash_record(&crash_path);

    let ips_rec = if include_macos_ips && cfg!(target_os = "macos") {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let dismissed_ts = read_crash_dismissed_ts(&crash_path);
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join("Library").join("Logs").join("DiagnosticReports"))
            .and_then(|dir| scan_macos_ips_reports_in(&dir, now, dismissed_ts))
    } else {
        None
    };

    match (panic_rec, ips_rec) {
        (Some(p), Some(i)) => {
            if i.ts >= p.ts {
                Some(i)
            } else {
                Some(p)
            }
        }
        (Some(p), None) => Some(p),
        (None, Some(i)) => Some(i),
        (None, None) => None,
    }
}

/// Attribute a [`CrashRecord`] to the most specific causal graph node based on its crashing
/// symbol, source file, and top stack frames (falling back to `"config_lifecycle"`).
pub fn classify_crash_node(crash: &CrashRecord) -> &'static str {
    let mut hay = String::with_capacity(crash.location.len() + crash.message.len() + 256);
    hay.push_str(&crash.location);
    hay.push('\n');
    hay.push_str(&crash.message);
    for frame in crash.backtrace.iter().take(8) {
        hay.push('\n');
        hay.push_str(frame);
    }
    let lower = hay.to_ascii_lowercase();

    if lower.contains("cgvirtualdisplay")
        || lower.contains("virtual_display")
        || lower.contains("id_macos_vd")
        || lower.contains("standalone_vd")
    {
        "virtual_display"
    } else if lower.contains("screencapturekit")
        || lower.contains("videotoolbox")
        || lower.contains("vtcompression")
        || lower.contains("scstream")
        || lower.contains("macos/bridge.m")
        || lower.contains("id_macos_capture")
        || lower.contains("platform/macos.rs")
    {
        "capture_macos"
    } else if lower.contains("ffmpeg_capture")
        || lower.contains("platform/windows.rs")
        || lower.contains("platform/linux.rs")
        || lower.contains("auto_screenshot")
    {
        "capture_ffmpeg"
    } else if lower.contains("ws_stream")
        || lower.contains("web/routes")
        || lower.contains("web/mod")
        || lower.contains("web/tls")
        || lower.contains("fmp4")
    {
        "web_stream"
    } else if lower.contains("usbmux") {
        "usb_transport"
    } else if lower.contains("transport/wifi") || lower.contains("bonjour") || lower.contains("mdns") {
        "wifi_transport"
    } else if lower.contains("web/p2p") {
        "p2p_relay"
    } else if lower.contains("cgevent") || lower.contains("gestures") || lower.contains("inject_mouse") {
        "input_gestures"
    } else {
        "config_lifecycle"
    }
}

pub fn clear_last_crash_record(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(ts_path) = crash_dismissed_ts_path(path) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(parent) = ts_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(ts_path, now.to_string());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Error,
}

impl Severity {
    fn weight(self) -> u32 {
        match self {
            Severity::Ok => 0,
            Severity::Info => 1,
            Severity::Warn => 10,
            Severity::Error => 30,
        }
    }

    fn zh_label(self) -> &'static str {
        match self {
            Severity::Ok => "正常",
            Severity::Info => "提示",
            Severity::Warn => "警告",
            Severity::Error => "异常",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSymptom {
    #[default]
    Auto,
    BlackScreen,
    LagStutter,
    CannotConnect,
    InputFailed,
    WindowOrVd,
}

impl DiagnosticSymptom {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "black_screen" | "black" | "no_video" => Self::BlackScreen,
            "lag_stutter" | "lag" | "stutter" | "freeze" => Self::LagStutter,
            "cannot_connect" | "connect" | "qr" | "network" => Self::CannotConnect,
            "input_failed" | "input" | "control" | "gesture" => Self::InputFailed,
            "window_or_vd" | "window" | "vd" | "virtual_display" => Self::WindowOrVd,
            _ => Self::Auto,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Auto => "一键全面自检",
            Self::BlackScreen => "黑屏或无画面",
            Self::LagStutter => "画面卡顿 / 掉帧 / 花屏",
            Self::CannotConnect => "无法连接 / 扫码打不开",
            Self::InputFailed => "无法控屏 / 点击或手势无效",
            Self::WindowOrVd => "单窗口或虚拟屏异常",
        }
    }

    fn focus_nodes(self) -> &'static [&'static str] {
        match self {
            Self::Auto => &[],
            Self::BlackScreen => &[
                "permissions",
                "capture_macos",
                "capture_ffmpeg",
                "virtual_display",
                "window_share",
                "auth_lock",
                "web_stream",
                "browser_player",
            ],
            Self::LagStutter => &[
                "wifi_transport",
                "capture_macos",
                "capture_ffmpeg",
                "p2p_relay",
                "web_stream",
                "browser_player",
                "config_lifecycle",
            ],
            Self::CannotConnect => &[
                "auth_lock",
                "wifi_transport",
                "usb_transport",
                "web_stream",
                "browser_player",
                "config_lifecycle",
            ],
            Self::InputFailed => &[
                "permissions",
                "input_gestures",
                "virtual_display",
                "auth_lock",
                "browser_player",
            ],
            Self::WindowOrVd => &[
                "window_share",
                "virtual_display",
                "permissions",
                "capture_macos",
                "web_stream",
                "browser_player",
            ],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NodeSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub short_label: &'static str,
    /// Layout column: 0 = Foundations/Policy, 1 = Capture/Screens, 2 = Transport/Distribution/Input
    pub layer: u8,
    /// Unique strict topological tie-break rank (0..N-1) so equal-severity causal dominance
    /// induces a strict partial order (DAG) even when `GRAPH_EDGES` contains feedback cycles.
    /// Formally verified by `docs/tla/DiagnosticsCausalGraph.tla`.
    pub topo_rank: u8,
    pub source_files: &'static [&'static str],
    pub default_hint: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct EdgeSpec {
    pub from: &'static str,
    pub to: &'static str,
    pub reason: &'static str,
}

pub const GRAPH_NODES: &[NodeSpec] = &[
    NodeSpec {
        id: "permissions",
        label: "系统权限门禁",
        short_label: "系统权限",
        layer: 0,
        topo_rank: 1,
        source_files: &["src/platform/macos.rs", "macos/bridge.m", "src/session/data_channel.rs"],
        default_hint: "检查系统「屏幕录制」与「辅助功能」授权并在授权后重启或重检。",
    },
    NodeSpec {
        id: "config_lifecycle",
        label: "配置持久化与省电周期",
        short_label: "配置/周期",
        layer: 0,
        topo_rank: 0,
        source_files: &["src/session/config_store.rs", "src/user_config.rs", "src/main.rs"],
        default_hint: "检查 ~/.config/idis.yaml 语法是否损坏，或是否开启了极简省电模式。",
    },
    NodeSpec {
        id: "auth_lock",
        label: "审批、鉴权与主机锁屏",
        short_label: "审批/锁屏",
        layer: 0,
        topo_rank: 2,
        source_files: &["src/session/lock_policy.rs", "src/trust.rs", "src/web/routes.rs"],
        default_hint: "确认主机是否锁屏触发了锁屏策略、是否有待审批请求，或观看口令已变更。",
    },
    NodeSpec {
        id: "virtual_display",
        label: "虚拟屏与分辨率拓扑",
        short_label: "虚拟屏拓扑",
        layer: 1,
        topo_rank: 3,
        source_files: &["macos/bridge.m", "src/session/window_routing.rs", "src/session/handshake.rs"],
        default_hint: "在系统显示器设置中核对虚拟屏排列与缩放，必要时重建虚拟屏或重置画质。",
    },
    NodeSpec {
        id: "window_share",
        label: "单窗口采集与屏幕路由",
        short_label: "单窗/路由",
        layer: 1,
        topo_rank: 4,
        source_files: &["macos/bridge.m", "src/session/web_screen.rs", "src/session/flow_control.rs"],
        default_hint: "确保共享的应用窗口未被关闭或最小化，刷新窗口列表后重新选择。",
    },
    NodeSpec {
        id: "capture_macos",
        label: "macOS 原生采集与编码",
        short_label: "macOS 采集",
        layer: 1,
        topo_rank: 5,
        source_files: &["macos/bridge.m", "src/platform/macos.rs", "src/session/data_channel.rs"],
        default_hint: "ScreenCaptureKit / VideoToolbox 异常时可先确认录屏权限，再尝试重连画面或重启 idis。",
    },
    NodeSpec {
        id: "capture_ffmpeg",
        label: "FFmpeg / 跨平台采集",
        short_label: "FFmpeg采集",
        layer: 1,
        topo_rank: 6,
        source_files: &[
            "src/platform/ffmpeg_capture.rs",
            "src/platform/windows.rs",
            "src/platform/linux.rs",
            "src/session/auto_screenshot.rs",
        ],
        default_hint: "检查 FFmpeg 可执行路径、Windows 显卡驱动/DXGI 状态或 Linux X11 会话环境。",
    },
    NodeSpec {
        id: "usb_transport",
        label: "USB / usbmuxd 隧道",
        short_label: "USB 通道",
        layer: 2,
        topo_rank: 7,
        source_files: &["src/transport/usbmux.rs", "src/session/handshake.rs"],
        default_hint: "检查数据线与 iPad 信任弹窗；Windows 需安装 Apple 移动设备驱动 (usbmuxd)。",
    },
    NodeSpec {
        id: "wifi_transport",
        label: "Wi-Fi / Bonjour 与 ABR",
        short_label: "Wi-Fi/ABR",
        layer: 2,
        topo_rank: 8,
        source_files: &["src/transport/wifi.rs", "src/platform/mdns.rs", "src/session/data_channel.rs"],
        default_hint: "确认主机与设备在同一局域网、系统防火墙未拦截数据端口，并核对弱网丢帧情况。",
    },
    NodeSpec {
        id: "web_stream",
        label: "网页端口、WS 与视频流",
        short_label: "网页画面流",
        layer: 2,
        topo_rank: 9,
        source_files: &["src/web/mod.rs", "src/web/ws_stream.rs", "src/session/web_screen.rs"],
        default_hint: "核对「连接与总览」中浏览器观看是否已开启，局域网设备能否访问随机观看端口。",
    },
    NodeSpec {
        id: "p2p_relay",
        label: "局域网 WebRTC P2P 接力",
        short_label: "P2P 接力",
        layer: 2,
        topo_rank: 11,
        source_files: &["src/web/p2p.rs", "src/web/ws_stream.rs"],
        default_hint: "P2P 接力异常时会自动回退到 WS 直连；如频繁卡顿可在「显示与手势 → 进阶调优」中关闭 P2P。",
    },
    NodeSpec {
        id: "input_gestures",
        label: "远程键鼠控屏与手势",
        short_label: "控屏/手势",
        layer: 2,
        topo_rank: 10,
        source_files: &["src/session/data_channel.rs", "src/session/web_screen.rs", "src/session/gestures.rs"],
        default_hint: "确认全局「远程控屏」已开启、对应观众已授予控屏权且系统辅助功能权限已放行。",
    },
    NodeSpec {
        id: "browser_player",
        label: "浏览器渲染 / MSE / PiP",
        short_label: "浏览器/MSE",
        layer: 2,
        topo_rank: 12,
        source_files: &[
            "src/web/viewer.html",
            "web-ui/src/player/directPipController.mjs",
            "web-ui/src/player/fmp4Core.mjs",
            "web-ui/src/App.tsx",
        ],
        default_hint: "如浏览器解码或画中画异常，尝试刷新页面、更换 Chrome/Safari 或点击「重连画面」。",
    },
];

pub const GRAPH_EDGES: &[EdgeSpec] = &[
    EdgeSpec { from: "permissions", to: "capture_macos", reason: "缺少录屏权限会直接阻断 macOS 采集" },
    EdgeSpec { from: "permissions", to: "input_gestures", reason: "缺少辅助功能权限会导致键鼠注入被系统丢弃" },
    EdgeSpec { from: "config_lifecycle", to: "permissions", reason: "配置损坏或省电模式会影响权限提示与运行策略" },
    EdgeSpec { from: "config_lifecycle", to: "virtual_display", reason: "分辨率/HiDPI 配置变更会触发虚拟屏重配" },
    EdgeSpec { from: "config_lifecycle", to: "auth_lock", reason: "YAML 损坏进入只读保护后信任与策略变更无法落盘" },
    EdgeSpec { from: "config_lifecycle", to: "capture_ffmpeg", reason: "FFmpeg 路径配置错误会导致跨平台采集启动失败" },
    EdgeSpec { from: "auth_lock", to: "capture_macos", reason: "主机锁屏策略会暂停或停止采集" },
    EdgeSpec { from: "auth_lock", to: "capture_ffmpeg", reason: "主机锁屏或桌面切换会中断 FFmpeg 采集" },
    EdgeSpec { from: "auth_lock", to: "wifi_transport", reason: "锁屏断开或未通过审批会拒绝 Wi-Fi 会话" },
    EdgeSpec { from: "auth_lock", to: "web_stream", reason: "口令失效、锁屏断开或未审批会关闭网页流" },
    EdgeSpec { from: "virtual_display", to: "capture_macos", reason: "虚拟屏创建失败或拓扑漂移会引发采集空帧/重建" },
    EdgeSpec { from: "virtual_display", to: "input_gestures", reason: "虚拟屏边界异常会导致远程点击坐标错位" },
    EdgeSpec { from: "virtual_display", to: "web_stream", reason: "虚拟屏销毁会停止对应的按需网页流" },
    EdgeSpec { from: "window_share", to: "web_stream", reason: "共享窗口关闭或不可见会导致网页单窗画面中断" },
    EdgeSpec { from: "capture_macos", to: "wifi_transport", reason: "上游采集/编码终止会导致 iPad 推流中断" },
    EdgeSpec { from: "capture_macos", to: "usb_transport", reason: "上游采集/编码终止会导致 USB 推流中断" },
    EdgeSpec { from: "capture_macos", to: "web_stream", reason: "上游采集/编码异常会导致网页端黑屏或断流" },
    EdgeSpec { from: "capture_ffmpeg", to: "wifi_transport", reason: "FFmpeg 异常退出会关闭 iPad 帧通道" },
    EdgeSpec { from: "capture_ffmpeg", to: "web_stream", reason: "FFmpeg 异常退出会导致网页端无画面" },
    EdgeSpec { from: "wifi_transport", to: "capture_macos", reason: "网络拥塞触发 ABR 动态降档调整采集编码" },
    EdgeSpec { from: "usb_transport", to: "virtual_display", reason: "USB iPad 断连会触发虚拟屏释放与回退" },
    EdgeSpec { from: "web_stream", to: "p2p_relay", reason: "网页连接切屏或心跳超时会使 P2P 子树回退" },
    EdgeSpec { from: "p2p_relay", to: "web_stream", reason: "P2P 回退直连会增加主机网页带宽负载" },
    EdgeSpec { from: "input_gestures", to: "p2p_relay", reason: "进入远程主控的观众会退出 P2P 改走低延迟直连" },
    EdgeSpec { from: "web_stream", to: "browser_player", reason: "网页视频流中断或异常关闭会导致浏览器播放器报错" },
    EdgeSpec { from: "p2p_relay", to: "browser_player", reason: "P2P 接力卡顿或握手异常会触发播放器切换重连" },
    EdgeSpec { from: "capture_macos", to: "browser_player", reason: "上游编码参数异常或缺失关键帧会引发浏览器 MSE 解码报错" },
];

/// Per-session live streaming & display geometry telemetry fed into the tuning advisor.
#[derive(Debug, Clone, Default)]
pub struct SessionTelemetryInput {
    pub transport: String,
    pub native_width: u32,
    pub native_height: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub coded_width: u32,
    pub coded_height: u32,
    pub hidpi: u32,
    pub frames_sent: u64,
    pub dropped_frames: u64,
    pub actual_fps: f32,
    pub actual_bitrate_kbps: u32,
    pub in_flight: u32,
    pub max_in_flight: u32,
    pub auto_max_in_flight: bool,
    pub abr_tier: u32,
    pub rtt_ms: Option<u32>,
}

/// Live runtime state snapshot fed into the diagnostic analyzer.
#[derive(Debug, Clone, Default)]
pub struct RuntimeDiagnosticInput {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub screen_recording_required: bool,
    pub screen_recording_granted: bool,
    pub accessibility_required: bool,
    pub accessibility_granted: bool,
    pub last_capture_error_code: Option<String>,
    pub last_capture_error_msg: Option<String>,
    pub config_corrupt: bool,
    pub config_parse_error: Option<String>,
    pub low_power: bool,
    pub allow_input: bool,
    pub host_screen_locked: bool,
    pub host_lock_enforced: bool,
    pub view_token_enabled: bool,
    pub max_web_viewers: usize,
    pub active_web_viewers: usize,
    pub viewer_listener_active: bool,
    pub wifi_enabled: bool,
    pub lan_ip_count: usize,
    pub pending_approvals_count: usize,
    pub active_ipad_sessions: usize,
    pub max_abr_tier: u32,
    pub total_dropped_frames: u64,
    pub any_session_paused: bool,
    pub input_dropped_no_permission: u64,
    pub input_dropped_view_only: u64,
    pub input_decode_errors: u64,
    pub p2p_enabled: bool,
    pub p2p_total_viewers: usize,
    pub p2p_fallback_viewers: usize,
    pub p2p_inactive_reason: Option<String>,
    pub auto_screenshot_error: Option<String>,
    pub last_crash: Option<CrashRecord>,
    // Current configured video & flow-control baselines (0 = unspecified/default in unit tests)
    pub cfg_width: u32,
    pub cfg_height: u32,
    pub cfg_fps: u32,
    pub cfg_bitrate_mbps: u32,
    pub cfg_hidpi: u32,
    pub cfg_max_pixel_edge: u32,
    pub cfg_adaptive_quality: bool,
    pub cfg_auto_max_in_flight: bool,
    pub cfg_max_in_flight: u32,
    pub cfg_web_width: u32,
    pub cfg_web_height: u32,
    pub cfg_web_fps: u32,
    pub cfg_web_bitrate_mbps: u32,
    pub cfg_web_hidpi: u32,
    pub cfg_web_max_pixel_edge: u32,
    pub cfg_wifi_send_timeout_secs: u32,
    pub ipad_sessions: Vec<SessionTelemetryInput>,
}

/// Single quantitative parameter change suggested by the self-check tuning advisor.
#[derive(Debug, Clone, Serialize)]
pub struct TuningChange {
    pub key: String,
    pub label: String,
    pub current: String,
    pub recommended: String,
    pub reason: String,
}

/// Actionable configuration tuning bundle computed from real telemetry (network, resolution, decode).
#[derive(Debug, Clone, Serialize)]
pub struct TuningRecommendation {
    /// `"resolution_mismatch"` | `"client_decode_slow"` | `"network_congestion"` | `"browser_decode_pressure"` | `"wifi_send_timeout"`
    pub category: String,
    pub title: String,
    pub summary: String,
    pub changes: Vec<TuningChange>,
    /// Ready-to-POST JSON patch for `POST /api/admin/settings`.
    pub settings_patch: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEvidence {
    pub kind: &'static str, // "live_state" | "recent_log" | "history_log" | "trace_event"
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub summary: String,
    pub detail: String,
    pub remediation: String,
    pub source_hint: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticNodeResult {
    pub id: String,
    pub label: String,
    pub short_label: String,
    pub layer: u8,
    pub status: Severity,
    /// "root_cause" | "downstream" | "historical" | "healthy"
    pub role: String,
    pub score: u32,
    pub symptom_relevant: bool,
    pub caused_by: Vec<String>,
    pub source_files: Vec<String>,
    pub remediation: String,
    pub evidence: Vec<DiagnosticEvidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEdgeResult {
    pub from: String,
    pub to: String,
    pub reason: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticReport {
    pub generated_at: u64,
    pub symptom: DiagnosticSymptom,
    pub symptom_label: String,
    pub overall_status: Severity,
    pub summary: String,
    pub root_cause_ids: Vec<String>,
    pub downstream_ids: Vec<String>,
    pub nodes: Vec<DiagnosticNodeResult>,
    pub edges: Vec<DiagnosticEdgeResult>,
    pub analyzed_log_count: usize,
    pub analyzed_event_count: usize,
    pub analyzed_client_event_count: usize,
    pub has_crash_record: bool,
    pub recent_window_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_tuning: Vec<TuningRecommendation>,
    pub feedback_markdown: String,
    pub issue_title: String,
    pub issue_url: String,
}

fn scrub_text(input: &str) -> String {
    let s1 = sanitize_log_message(input);
    let s2 = redact_bundle_network_text(&s1);
    redact_home_paths(&s2)
}

fn redact_home_paths(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in ["/Users/", "/home/", "C:\\Users\\"] {
        while let Some(pos) = out.find(prefix) {
            let after = pos + prefix.len();
            let rest = &out[after..];
            let sep_len = rest
                .find(|c: char| c == '/' || c == '\\' || c.is_whitespace() || c == '"' || c == '\'' || c == ')')
                .unwrap_or(rest.len());
            if sep_len == 0 || &rest[..sep_len] == "<redacted>" {
                break;
            }
            let replacement = format!("{prefix}<redacted>");
            out.replace_range(pos..after + sep_len, &replacement);
        }
    }
    out
}

fn percent_encode_uri(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn push_evidence(
    map: &mut HashMap<&'static str, Vec<DiagnosticEvidence>>,
    node_id: &'static str,
    ev: DiagnosticEvidence,
) {
    let list = map.entry(node_id).or_default();
    if let Some(existing) = list
        .iter_mut()
        .find(|x| x.kind == ev.kind && x.summary == ev.summary)
    {
        existing.count += ev.count;
        if ev.severity > existing.severity {
            existing.severity = ev.severity;
        }
        return;
    }
    if list.len() < MAX_EVIDENCE_PER_NODE {
        list.push(ev);
    }
}

/// Run the knowledge-graph self-check analyzer over runtime state, recent logs, and debug events.
pub fn analyze(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
) -> DiagnosticReport {
    analyze_with_client_events(symptom, rt, logs, trace_events, &[])
}

pub fn analyze_with_client_events(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
) -> DiagnosticReport {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    analyze_at_with_client_events(now_secs, symptom, rt, logs, trace_events, client_events)
}

pub fn analyze_at(
    now_secs: u64,
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
) -> DiagnosticReport {
    analyze_at_with_client_events(now_secs, symptom, rt, logs, trace_events, &[])
}

pub fn analyze_at_with_client_events(
    now_secs: u64,
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
) -> DiagnosticReport {
    let mut evidence_map: HashMap<&'static str, Vec<DiagnosticEvidence>> = HashMap::new();

    // ==================== 1. Strong-typed Live Runtime Probes ====================
    if rt.screen_recording_required && !rt.screen_recording_granted {
        push_evidence(
            &mut evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "未授予 macOS「屏幕录制」权限".into(),
                detail: "当前进程无屏幕录制授权，无法采集桌面或应用窗口画面。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 屏幕录制，启用 idis 后重启应用。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if rt.accessibility_required && !rt.accessibility_granted && (rt.allow_input || symptom == DiagnosticSymptom::InputFailed) {
        push_evidence(
            &mut evidence_map,
            "permissions",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if rt.allow_input { Severity::Warn } else { Severity::Info },
                event_id: None,
                summary: "未授予 macOS「辅助功能」权限".into(),
                detail: "远程鼠标点击、键盘输入与边缘手势会被系统静默丢弃。".into(),
                remediation: "前往系统设置 → 隐私与安全性 → 辅助功能，启用 idis（立即生效）。".into(),
                source_hint: "src/platform/macos.rs".into(),
                count: 1,
            },
        );
    }
    if let Some(ref code) = rt.last_capture_error_code {
        let target_node = if code == "screen_recording_denied" {
            "permissions"
        } else if rt.os == "macos" {
            "capture_macos"
        } else {
            "capture_ffmpeg"
        };
        let detail = scrub_text(rt.last_capture_error_msg.as_deref().unwrap_or(code));
        push_evidence(
            &mut evidence_map,
            target_node,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: format!("最近一次屏幕采集报错 ({code})"),
                detail,
                remediation: if code == "screen_recording_denied" {
                    "请先授予系统屏幕录制权限后重连。".into()
                } else {
                    "检查目标屏幕是否在线或尝试切换为镜像主屏后重连。".into()
                },
                source_hint: if rt.os == "macos" {
                    "macos/bridge.m".into()
                } else {
                    "src/platform/ffmpeg_capture.rs".into()
                },
                count: 1,
            },
        );
    }
    if let Some(ref crash) = rt.last_crash {
        let target_node = classify_crash_node(crash);
        let crash_label = if crash.kind == "macos_ips" {
            let sig = crash.signal.as_deref().unwrap_or("原生异常");
            format!("检测到上次运行发生原生进程崩溃 ({sig} @ {})", scrub_text(&crash.location))
        } else {
            format!("检测到上次运行发生进程崩溃 (panic @ {})", scrub_text(&crash.location))
        };
        let detail_with_frame = if let Some(top_frame) = crash.backtrace.first() {
            format!(
                "{} | 栈顶: {}",
                scrub_text(&crash.message),
                scrub_text(top_frame)
            )
        } else {
            scrub_text(&crash.message)
        };
        push_evidence(
            &mut evidence_map,
            target_node,
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: crash_label,
                detail: truncate_chars(&detail_with_frame, 200),
                remediation: "建议点击「一键提 GitHub Issue」将脱敏崩溃定位与调用栈反馈给开发者，反馈后可清除此崩溃标记。".into(),
                source_hint: scrub_text(&crash.location),
                count: 1,
            },
        );
    }
    if rt.config_corrupt {
        let detail = scrub_text(
            rt.config_parse_error
                .as_deref()
                .unwrap_or("配置文件语法解析失败，当前已进入只读保护"),
        );
        push_evidence(
            &mut evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "配置文件 idis.yaml 语法损坏（只读保护中）".into(),
                detail,
                remediation: "在「全局配置 → 配置文件」中修正 YAML 语法，或点击「强制重建默认配置」。".into(),
                source_hint: "src/session/mod.rs".into(),
                count: 1,
            },
        );
    }
    if rt.low_power {
        let sev = if matches!(
            symptom,
            DiagnosticSymptom::CannotConnect
                | DiagnosticSymptom::BlackScreen
                | DiagnosticSymptom::LagStutter
        ) {
            Severity::Warn
        } else {
            Severity::Info
        };
        push_evidence(
            &mut evidence_map,
            "config_lifecycle",
            DiagnosticEvidence {
                kind: "live_state",
                severity: sev,
                event_id: None,
                summary: "极简省电模式当前已开启".into(),
                detail: "省电模式会暂停所有对外网页观看、关闭 P2P 并限制 iPad 为 15fps / 4Mbps。".into(),
                remediation: "如需恢复网页观看或高帧率画质，点击顶部状态条「省电模式」关闭。".into(),
                source_hint: "src/session/config_store.rs".into(),
                count: 1,
            },
        );
    }
    if rt.host_screen_locked {
        push_evidence(
            &mut evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: if rt.host_lock_enforced { Severity::Warn } else { Severity::Info },
                event_id: None,
                summary: if rt.host_lock_enforced {
                    "主机当前已锁屏，锁屏保护策略已生效".into()
                } else {
                    "主机当前已锁屏（策略延迟计时中）".into()
                },
                detail: "锁屏期间投屏可能会暂停或断开，并拦截远程输入。".into(),
                remediation: "解锁主机屏幕后自动恢复，或在「全局配置 → 锁屏后策略」中调整。".into(),
                source_hint: "src/session/lock_policy.rs".into(),
                count: 1,
            },
        );
    }
    if rt.pending_approvals_count > 0 {
        push_evidence(
            &mut evidence_map,
            "auth_lock",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("有 {} 个设备/浏览器正在等待管理员审批", rt.pending_approvals_count),
                detail: "未点允许前，等待端会停留在等待审批页而看不到画面。".into(),
                remediation: "点击页面顶部待审批横幅中的「本次允许」或「允许并信任」。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: rt.pending_approvals_count,
            },
        );
    }
    if rt.wifi_enabled && rt.lan_ip_count == 0 {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "iPad Wi-Fi 已开启但未检测到局域网 IPv4 地址".into(),
                detail: "电脑可能未接入局域网 Wi-Fi，其他设备无法通过局域网地址连入。".into(),
                remediation: "检查电脑 Wi-Fi/有线网络连接，确保与 iPad 处于同一局域网。".into(),
                source_hint: "src/netinfo.rs".into(),
                count: 1,
            },
        );
    }
    if !rt.low_power && rt.view_token_enabled && rt.max_web_viewers > 0 && !rt.viewer_listener_active {
        push_evidence(
            &mut evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Error,
                event_id: None,
                summary: "对外浏览器观看已启用但观看端口未在监听".into(),
                detail: format!("上限={} · 口令=已设置 · 端口监听=关", rt.max_web_viewers),
                remediation: "前往「连接与总览」尝试先暂停再恢复观看，或重启 idis 重新绑定端口。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    } else if !rt.low_power
        && (!rt.view_token_enabled || rt.max_web_viewers == 0 || !rt.viewer_listener_active)
        && symptom == DiagnosticSymptom::CannotConnect
    {
        push_evidence(
            &mut evidence_map,
            "web_stream",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "对外浏览器观看当前未开启或已暂停".into(),
                detail: format!(
                    "口令={} · 上限={} · 端口监听={}",
                    if rt.view_token_enabled { "已设置" } else { "未设置" },
                    rt.max_web_viewers,
                    if rt.viewer_listener_active { "开" } else { "关" }
                ),
                remediation: "前往「连接与总览」点击「开启观看 / 恢复观看」即可重新生成扫码链接。".into(),
                source_hint: "src/web/mod.rs".into(),
                count: 1,
            },
        );
    }
    let (total_frames, drop_ratio, drop_tier) = compute_drop_congestion(rt);
    if rt.max_abr_tier > 0 || drop_tier > 0 {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: if total_frames >= 20 && drop_ratio >= 0.01 {
                    format!(
                        "检测到传输拥塞信号（ABR 档位 T{} · 累计丢帧 {} / {:.1}%）",
                        rt.max_abr_tier,
                        rt.total_dropped_frames,
                        drop_ratio * 100.0
                    )
                } else {
                    format!(
                        "检测到传输拥塞信号（ABR 档位 T{} · 累计丢帧 {}）",
                        rt.max_abr_tier, rt.total_dropped_frames
                    )
                },
                detail: "局域网带宽波动或 RTT 升高会触发降档与丢帧。".into(),
                remediation: "靠近路由器、切至 5GHz Wi-Fi 或改用 USB 数据线直连，也可适当调低码率。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: 1,
            },
        );
    }
    if rt.any_session_paused && symptom == DiagnosticSymptom::BlackScreen {
        push_evidence(
            &mut evidence_map,
            "wifi_transport",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Info,
                event_id: None,
                summary: "当前存在处于「已暂停」状态的 iPad 投屏会话".into(),
                detail: "可能由边缘手势暂停或主机锁屏暂停触发。".into(),
                remediation: "通过边缘手势恢复投屏，或断开后重连。".into(),
                source_hint: "src/session/flow_control.rs".into(),
                count: 1,
            },
        );
    }
    if rt.input_dropped_no_permission > 0 {
        push_evidence(
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("已有 {} 次远程输入因缺少系统权限被丢弃", rt.input_dropped_no_permission),
                detail: "主机收到了远程点击/按键，但无法注入到操作系统。".into(),
                remediation: "请授予系统「辅助功能」权限。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_dropped_no_permission as usize,
            },
        );
    }
    if !rt.allow_input && (rt.input_dropped_view_only > 0 || symptom == DiagnosticSymptom::InputFailed) {
        push_evidence(
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: "全局「远程控屏」总开关当前为关闭状态（仅观看）".into(),
                detail: format!(
                    "当前处于仅观看模式（已忽略只读输入 {} 次）。",
                    rt.input_dropped_view_only
                ),
                remediation: "点击顶部状态条「远程控屏」开启总开关，并在「在线连接」为对应观众点「允许控屏」。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: 1,
            },
        );
    }
    if rt.input_decode_errors > 0 {
        push_evidence(
            &mut evidence_map,
            "input_gestures",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("发生 {} 次远程输入数据包解码失败", rt.input_decode_errors),
                detail: "请反馈日志与客户端版本给开发者排查协议兼容问题。".into(),
                remediation: "尝试重连设备，若持续出现请点击下方按钮提交 Issue。".into(),
                source_hint: "src/session/data_channel.rs".into(),
                count: rt.input_decode_errors as usize,
            },
        );
    }
    if rt.p2p_enabled && (rt.p2p_fallback_viewers > 0 || (rt.p2p_total_viewers >= 2 && rt.p2p_inactive_reason.is_some())) {
        let reason = rt
            .p2p_inactive_reason
            .as_deref()
            .unwrap_or("部分观众已回退直连");
        push_evidence(
            &mut evidence_map,
            "p2p_relay",
            DiagnosticEvidence {
                kind: "live_state",
                severity: Severity::Warn,
                event_id: None,
                summary: format!("局域网 P2P 接力未完全激活或发生回退（{reason}）"),
                detail: format!(
                    "在线 {} 位观众中，{} 位曾发生 P2P 回退直连。",
                    rt.p2p_total_viewers, rt.p2p_fallback_viewers
                ),
                remediation: "已自动回退 WS 直连保底；如局域网屏蔽 WebRTC，可在「显示与手势 → 进阶调优」关闭 P2P。".into(),
                source_hint: "src/web/p2p.rs".into(),
                count: rt.p2p_fallback_viewers.max(1),
            },
        );
    }
    if let Some(ref err) = rt.auto_screenshot_error {
        if !err.trim().is_empty() {
            push_evidence(
                &mut evidence_map,
                "capture_ffmpeg",
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: Severity::Warn,
                    event_id: None,
                    summary: "持续截屏最近一次执行报错".into(),
                    detail: scrub_text(err),
                    remediation: "检查「全局配置 → 截屏保存路径」写入权限及目标屏幕是否在线。".into(),
                    source_hint: "src/session/auto_screenshot.rs".into(),
                    count: 1,
                },
            );
        }
    }

    // ==================== 2. Time-Windowed Log Buffer Scan (Strict IDIS-XXXX Event ID Binding) ====================
    let push_code_evidence = |evidence_map: &mut HashMap<&'static str, Vec<DiagnosticEvidence>>,
                              code: LogCode,
                              is_recent: bool,
                              kind_recent: &'static str,
                              kind_hist: &'static str,
                              hist_suffix: &'static str,
                              detail: String| {
        let mut stack = vec![code];
        while let Some(c) = stack.pop() {
            let Some(diag) = c.diagnostic() else {
                continue;
            };
            let effective_sev = if is_recent {
                diag.severity
            } else {
                // Historical log (>5 min ago): keep as low-noise reference, never trigger false red alert!
                Severity::Info
            };
            push_evidence(
                evidence_map,
                diag.node_id,
                DiagnosticEvidence {
                    kind: if is_recent { kind_recent } else { kind_hist },
                    severity: effective_sev,
                    event_id: Some(c.as_str().to_string()),
                    summary: if is_recent {
                        diag.summary.to_string()
                    } else {
                        format!("{}{hist_suffix}", diag.summary)
                    },
                    detail: detail.clone(),
                    remediation: diag.remediation.to_string(),
                    source_hint: diag.source_hint.to_string(),
                    count: 1,
                },
            );
            if let Some(extra) = diag.also_implicates {
                stack.push(extra);
            }
        }
    };

    let recent_cutoff = now_secs.saturating_sub(RECENT_WINDOW_SECS);
    for entry in logs {
        let Some(code) = entry
            .event_id
            .as_deref()
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::extract_from_message(&entry.message))
        else {
            continue;
        };
        let is_recent = entry.ts == 0 || entry.ts >= recent_cutoff;
        let clean_detail = truncate_chars(&scrub_text(&entry.message), 160);
        push_code_evidence(
            &mut evidence_map,
            code,
            is_recent,
            "recent_log",
            "history_log",
            "（历史记录）",
            clean_detail,
        );
    }

    // ==================== 3. Structured Debug Trace & Browser Fault Events Scan ====================
    let recent_cutoff_ms = recent_cutoff.saturating_mul(1000);
    for ev in trace_events {
        let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
        let is_recent = ts_ms == 0 || ts_ms >= recent_cutoff_ms;
        let cat = ev.get("cat").and_then(Value::as_str).unwrap_or("");
        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
        let data_str = ev.get("data").map(|v| v.to_string()).unwrap_or_default();
        if cat == "browser_fault" || is_critical_browser_fault(name) {
            let (sev, sum, rem, hint) = classify_browser_fault(name);
            let effective_sev = if is_recent { sev } else { Severity::Info };
            push_evidence(
                &mut evidence_map,
                "browser_player",
                DiagnosticEvidence {
                    kind: "trace_event",
                    severity: effective_sev,
                    event_id: None,
                    summary: if is_recent {
                        sum.to_string()
                    } else {
                        format!("{sum}（历史事件）")
                    },
                    detail: truncate_chars(&scrub_text(&format!("[browser] {name}: {data_str}")), 160),
                    remediation: rem.to_string(),
                    source_hint: hint.to_string(),
                    count: 1,
                },
            );
            continue;
        }
        let Some(code) = ev
            .get("data")
            .and_then(|d| d.get("event_id"))
            .and_then(Value::as_str)
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::from_macos_trace_event(name))
        else {
            continue;
        };
        let clean_detail = truncate_chars(&scrub_text(&format!("[{cat}] {name}: {data_str}")), 160);
        push_code_evidence(
            &mut evidence_map,
            code,
            is_recent,
            "trace_event",
            "trace_event",
            "（历史事件）",
            clean_detail,
        );
    }

    // ==================== 3b. Admin Browser Client-Side Diagnostic Events ====================
    for cev in client_events.iter().take(40) {
        let is_recent = cev.ts_ms == 0 || cev.ts_ms >= recent_cutoff_ms;
        let (sev, default_sum, rem, hint) = classify_browser_fault(&cev.kind);
        let effective_sev = if is_recent { sev } else { Severity::Info };
        let clean_sum = if cev.summary.trim().is_empty() {
            default_sum.to_string()
        } else {
            truncate_chars(&scrub_text(cev.summary.trim()), 100)
        };
        push_evidence(
            &mut evidence_map,
            "browser_player",
            DiagnosticEvidence {
                kind: "client_event",
                severity: effective_sev,
                event_id: None,
                summary: if is_recent {
                    clean_sum
                } else {
                    format!("{clean_sum}（历史记录）")
                },
                detail: truncate_chars(&scrub_text(&cev.detail), 160),
                remediation: rem.to_string(),
                source_hint: hint.to_string(),
                count: 1,
            },
        );
    }

    // ==================== 3c. Quantitative Resolution, Decode & Network Tuning Advisor ====================
    let recommended_tuning = compute_tuning_recommendations(
        symptom,
        rt,
        logs,
        trace_events,
        client_events,
        recent_cutoff,
        recent_cutoff_ms,
        &mut evidence_map,
    );

    // ==================== 4. Node Scoring & Causal Root-Cause Attribution ====================
    let focus_set: HashSet<&str> = symptom.focus_nodes().iter().copied().collect();
    let mut node_status: HashMap<&'static str, Severity> = HashMap::new();
    let mut node_score: HashMap<&'static str, u32> = HashMap::new();

    for spec in GRAPH_NODES {
        let evs = evidence_map.get(spec.id).map(Vec::as_slice).unwrap_or(&[]);
        let mut max_sev = Severity::Ok;
        let mut score = 0u32;
        for e in evs {
            if e.severity > max_sev {
                max_sev = e.severity;
            }
            score = score.saturating_add(e.severity.weight().saturating_mul((e.count.min(5)) as u32));
        }
        if focus_set.contains(spec.id) && max_sev >= Severity::Warn {
            score = score.saturating_add(15);
        }
        node_status.insert(spec.id, max_sev);
        node_score.insert(spec.id, score);
    }

    // Determine causal attribution using strict total-order dominance on (Severity, -topo_rank):
    // guarantees the active dominance graph is ALWAYS a strict DAG (zero mutual-suppression cycles),
    // so any non-empty set of >= Warn nodes ALWAYS yields >= 1 root_cause (verified by TLA+).
    let caused_by_map = compute_causal_attribution(&node_status);

    let mut nodes: Vec<DiagnosticNodeResult> = Vec::with_capacity(GRAPH_NODES.len());
    let mut root_cause_ids = Vec::new();
    let mut downstream_ids = Vec::new();

    for spec in GRAPH_NODES {
        let status = node_status.get(spec.id).copied().unwrap_or(Severity::Ok);
        let score = node_score.get(spec.id).copied().unwrap_or(0);
        let mut evs = evidence_map.remove(spec.id).unwrap_or_default();
        evs.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| b.count.cmp(&a.count)));
        let caused_by: Vec<String> = caused_by_map
            .get(spec.id)
            .map(|v| v.iter().map(|s| (*s).to_string()).collect())
            .unwrap_or_default();
        let role = if status >= Severity::Warn {
            if caused_by.is_empty() {
                root_cause_ids.push(spec.id.to_string());
                "root_cause".to_string()
            } else {
                downstream_ids.push(spec.id.to_string());
                "downstream".to_string()
            }
        } else if status == Severity::Info {
            "historical".to_string()
        } else {
            "healthy".to_string()
        };
        let remediation = evs
            .first()
            .map(|e| e.remediation.clone())
            .unwrap_or_else(|| spec.default_hint.to_string());

        nodes.push(DiagnosticNodeResult {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            short_label: spec.short_label.to_string(),
            layer: spec.layer,
            status,
            role,
            score,
            symptom_relevant: focus_set.is_empty() || focus_set.contains(spec.id),
            caused_by,
            source_files: spec.source_files.iter().map(|s| (*s).to_string()).collect(),
            remediation,
            evidence: evs,
        });
    }

    // Sort root_cause_ids & downstream_ids by score descending for deterministic ranking
    let score_lookup: HashMap<String, u32> = nodes.iter().map(|n| (n.id.clone(), n.score)).collect();
    root_cause_ids.sort_by(|a, b| {
        score_lookup
            .get(b)
            .copied()
            .unwrap_or(0)
            .cmp(&score_lookup.get(a).copied().unwrap_or(0))
    });
    downstream_ids.sort_by(|a, b| {
        score_lookup
            .get(b)
            .copied()
            .unwrap_or(0)
            .cmp(&score_lookup.get(a).copied().unwrap_or(0))
    });

    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    let edges: Vec<DiagnosticEdgeResult> = GRAPH_EDGES
        .iter()
        .map(|e| {
            let from_sev = node_status.get(e.from).copied().unwrap_or(Severity::Ok);
            let to_sev = node_status.get(e.to).copied().unwrap_or(Severity::Ok);
            let from_rank = rank_lookup.get(e.from).copied().unwrap_or(u8::MAX);
            let to_rank = rank_lookup.get(e.to).copied().unwrap_or(u8::MAX);
            DiagnosticEdgeResult {
                from: e.from.to_string(),
                to: e.to.to_string(),
                reason: e.reason.to_string(),
                active: edge_dominates(from_sev, from_rank, to_sev, to_rank),
            }
        })
        .collect();

    let overall_status = nodes
        .iter()
        .map(|n| n.status)
        .max()
        .unwrap_or(Severity::Ok);

    let label_map: BTreeMap<&str, &str> = GRAPH_NODES.iter().map(|n| (n.id, n.label)).collect();
    let summary = if !root_cause_ids.is_empty() {
        let top_labels: Vec<&str> = root_cause_ids
            .iter()
            .take(2)
            .filter_map(|id| label_map.get(id.as_str()).copied())
            .collect();
        if downstream_ids.is_empty() {
            format!("定位到 {} 处疑似根因：{}", root_cause_ids.len(), top_labels.join("、"))
        } else {
            format!(
                "定位到 {} 处疑似根因（{}），并连带影响 {} 个下游模块",
                root_cause_ids.len(),
                top_labels.join("、"),
                downstream_ids.len()
            )
        }
    } else if overall_status == Severity::Info {
        "当前运行状态正常，仅检测到少量常规状态提示或早期历史记录".to_string()
    } else {
        "未在当前运行态与近期日志中检测到异常（若问题刚发生，建议开启「调试日志」复现后再点击分析）"
            .to_string()
    };

    let (issue_title, feedback_markdown, issue_url) = build_feedback_and_issue_url(
        symptom,
        overall_status,
        &summary,
        rt,
        &nodes,
        &root_cause_ids,
        &downstream_ids,
        &recommended_tuning,
        logs.len(),
        trace_events.len(),
        client_events.len(),
    );

    DiagnosticReport {
        generated_at: now_secs,
        symptom,
        symptom_label: symptom.label_zh().to_string(),
        overall_status,
        summary,
        root_cause_ids,
        downstream_ids,
        nodes,
        edges,
        analyzed_log_count: logs.len(),
        analyzed_event_count: trace_events.len(),
        analyzed_client_event_count: client_events.len(),
        has_crash_record: rt.last_crash.is_some(),
        recent_window_secs: RECENT_WINDOW_SECS,
        recommended_tuning,
        feedback_markdown,
        issue_title,
        issue_url,
    }
}

fn snap_nice_bitrate(mbps: u32) -> u32 {
    const STEPS: &[u32] = &[2, 4, 6, 8, 10, 12, 16, 20, 24, 30, 40, 50, 60];
    *STEPS
        .iter()
        .rev()
        .find(|&&s| s <= mbps)
        .unwrap_or(&2)
}

fn snap_nice_fps(fps: u32) -> u32 {
    const STEPS: &[u32] = &[15, 20, 24, 30, 45, 60];
    *STEPS
        .iter()
        .rev()
        .find(|&&s| s <= fps)
        .unwrap_or(&15)
}

/// Compute `(total_frames, drop_ratio, drop_tier)` from session telemetry without treating
/// tiny lifetime drop ratios on long-running sessions (e.g. 148 drops / 54,000 frames = 0.27%)
/// as active congestion.
fn compute_drop_congestion(rt: &RuntimeDiagnosticInput) -> (u64, f64, u32) {
    let total_sent: u64 = rt.ipad_sessions.iter().map(|s| s.frames_sent).sum();
    let total_frames = total_sent.saturating_add(rt.total_dropped_frames);
    let drop_ratio = if total_sent > 0 && total_frames >= 20 {
        rt.total_dropped_frames as f64 / total_frames as f64
    } else {
        0.0
    };
    let drop_tier = if total_sent > 0 {
        if drop_ratio >= 0.25 && rt.total_dropped_frames >= 10 {
            3u32
        } else if drop_ratio >= 0.12 && rt.total_dropped_frames >= 10 {
            2u32
        } else if drop_ratio >= 0.05 && rt.total_dropped_frames >= 15 {
            1u32
        } else {
            0u32
        }
    } else if rt.total_dropped_frames >= 30 {
        // Fallback when zero frames were delivered (totally stalled stream or synthetic inputs).
        1u32
    } else {
        0u32
    };
    (total_frames, drop_ratio, drop_tier)
}

/// Parse the Wi-Fi write timeout threshold (in seconds) from an `IDIS-3107` (`WifiVideoSendFailed`)
/// log message. Returns:
/// - `Some(n)` (`n > 0`) when the message is a write-timeout disconnect with an explicit timeout
///   (`SO_SNDTIMEO=Ns` or `deadline exceeded (Mms)`).
/// - `Some(0)` when the message is a legacy write-timeout disconnect (`Resource temporarily
///   unavailable`, `os error 35`, `os error 11`, `timed out`, `WouldBlock`, `TimedOut`) without an
///   explicit threshold tag.
/// - `None` when the message is a non-timeout disconnect (e.g. `Broken pipe`, `Connection reset`).
fn parse_wifi_send_timeout_evidence(msg: &str) -> Option<u32> {
    if let Some(idx) = msg.find("SO_SNDTIMEO=") {
        let rest = &msg[idx + "SO_SNDTIMEO=".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(secs) = digits.parse::<u32>() {
            if secs > 0 {
                return Some(secs.clamp(1, 30));
            }
        }
    }
    if let Some(idx) = msg.find("deadline exceeded (") {
        let rest = &msg[idx + "deadline exceeded (".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(ms) = digits.parse::<u64>() {
            let secs = ((ms.saturating_add(500)) / 1000).clamp(1, 30) as u32;
            return Some(secs);
        }
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("write timeout")
        || lower.contains("timed out")
        || lower.contains("resource temporarily unavailable")
        || lower.contains("os error 35")
        || lower.contains("os error 11")
        || lower.contains("wouldblock")
    {
        return Some(0);
    }
    None
}

/// Compute concrete, actionable configuration recommendations from live iPad/Web telemetry:
/// 1. Resolution / HiDPI oversampling or aspect-ratio mismatch vs physical device panel
/// 2. Client hardware decoder / overall system stutter (pixel throughput bottleneck)
/// 3. Wi-Fi network congestion (ABR tier, drop ratio, RTT, measured throughput)
/// 4. Browser MSE decode / memory pressure (`mse_stall`, `quota_exceeded`, `tab_crash`)
/// 5. Wi-Fi video frame write-timeout disconnects (`IDIS-3107` -> `wifi_send_timeout_secs`)
#[allow(clippy::too_many_arguments)]
fn compute_tuning_recommendations(
    symptom: DiagnosticSymptom,
    rt: &RuntimeDiagnosticInput,
    logs: &[LogEntry],
    trace_events: &[Value],
    client_events: &[ClientDiagnosticEvent],
    recent_cutoff_secs: u64,
    recent_cutoff_ms: u64,
    evidence_map: &mut HashMap<&'static str, Vec<DiagnosticEvidence>>,
) -> Vec<TuningRecommendation> {
    let mut recs: Vec<TuningRecommendation> = Vec::new();
    let cfg_fps = if rt.cfg_fps > 0 { rt.cfg_fps } else { 30 };
    let cfg_bitrate = if rt.cfg_bitrate_mbps > 0 {
        rt.cfg_bitrate_mbps
    } else {
        16
    };
    let cfg_hidpi = if rt.cfg_hidpi > 0 { rt.cfg_hidpi } else { 1 };
    let cfg_edge = rt.cfg_max_pixel_edge;

    // 1) iPad Resolution / HiDPI Oversampling & Aspect Ratio Mismatch
    if let Some(sess) = rt
        .ipad_sessions
        .iter()
        .filter(|s| s.native_width >= 320 && s.native_height >= 240 && s.coded_width > 0 && s.coded_height > 0)
        .max_by(|a, b| {
            let ra = (a.coded_width as f64 * a.coded_height as f64)
                / (a.native_width as f64 * a.native_height as f64).max(1.0);
            let rb = (b.coded_width as f64 * b.coded_height as f64)
                / (b.native_width as f64 * b.native_height as f64).max(1.0);
            ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
        })
    {
        let nat_area = (sess.native_width as f64) * (sess.native_height as f64);
        let coded_area = (sess.coded_width as f64) * (sess.coded_height as f64);
        let area_ratio = coded_area / nat_area.max(1.0);
        let nat_max_edge = sess.native_width.max(sess.native_height);
        let coded_max_edge = sess.coded_width.max(sess.coded_height);

        let nat_aspect = sess.native_width.max(sess.native_height) as f64
            / sess.native_width.min(sess.native_height).max(1) as f64;
        let coded_aspect = sess.coded_width.max(sess.coded_height) as f64
            / sess.coded_width.min(sess.coded_height).max(1) as f64;
        let aspect_diff = ((coded_aspect / nat_aspect) - 1.0).abs();

        let oversampled = area_ratio > 1.35 || (coded_max_edge as f64) > (nat_max_edge as f64) * 1.15;
        let aspect_bad = rt.cfg_width > 0 && rt.cfg_height > 0 && aspect_diff > 0.12;

        if oversampled || aspect_bad {
            let mut changes = Vec::new();
            let mut patch = serde_json::Map::new();
            let ideal_edge = nat_max_edge.clamp(1024, 2560) & !1;

            if aspect_bad {
                patch.insert("width".into(), serde_json::json!(0));
                patch.insert("height".into(), serde_json::json!(0));
                changes.push(TuningChange {
                    key: "width".into(),
                    label: "iPad 逻辑分辨率".into(),
                    current: format!("{}×{}", rt.cfg_width, rt.cfg_height),
                    recommended: "自动匹配原设备比例 (0×0)".into(),
                    reason: format!(
                        "当前画面宽高比与设备原生 {}×{} 偏差 {:.0}%，易产生黑边并浪费编码像素",
                        sess.native_width,
                        sess.native_height,
                        aspect_diff * 100.0
                    ),
                });
            }

            if oversampled {
                if cfg_hidpi > 1 && (area_ratio >= 2.0 || symptom == DiagnosticSymptom::LagStutter) {
                    patch.insert("hidpi".into(), serde_json::json!(1));
                    changes.push(TuningChange {
                        key: "hidpi".into(),
                        label: "HiDPI 缩放倍率".into(),
                        current: format!("{cfg_hidpi}x (编码 {}×{})", sess.coded_width, sess.coded_height),
                        recommended: "1x".into(),
                        reason: format!(
                            "当前编码像素量为设备物理屏幕 ({}×{}) 的 {:.1} 倍，超出部分会被设备二次缩回，白耗编解码与带宽",
                            sess.native_width, sess.native_height, area_ratio
                        ),
                    });
                }
                if cfg_edge == 0 || cfg_edge > ideal_edge {
                    patch.insert("max_pixel_edge".into(), serde_json::json!(ideal_edge));
                    changes.push(TuningChange {
                        key: "max_pixel_edge".into(),
                        label: "最大编码边长上限".into(),
                        current: if cfg_edge == 0 {
                            format!("无限制 (当前最长边 {coded_max_edge}px)")
                        } else {
                            format!("{cfg_edge}px")
                        },
                        recommended: format!("{ideal_edge}px"),
                        reason: format!(
                            "对齐设备原生最长边 ({nat_max_edge}px)，避免高分辨率超采样拖慢编码与解码"
                        ),
                    });
                }
            }

            if !changes.is_empty() {
                let sev = if area_ratio >= 2.0 || symptom == DiagnosticSymptom::LagStutter {
                    Severity::Warn
                } else {
                    Severity::Info
                };
                let summary_txt = format!(
                    "当前编码分辨率 {}×{} 为设备原生 {}×{} 的 {:.1} 倍{}，建议收紧分辨率与像素上限",
                    sess.coded_width,
                    sess.coded_height,
                    sess.native_width,
                    sess.native_height,
                    area_ratio,
                    if aspect_bad { "且宽高比不匹配" } else { "" }
                );
                push_evidence(
                    evidence_map,
                    "virtual_display",
                    DiagnosticEvidence {
                        kind: "live_state",
                        severity: sev,
                        event_id: None,
                        summary: "检测到分辨率设置超出设备物理尺寸或比例不匹配".into(),
                        detail: summary_txt.clone(),
                        remediation: "点击上方「一键应用建议配置」将编码像素对齐设备原生尺寸。".into(),
                        source_hint: "src/diagnostics.rs".into(),
                        count: 1,
                    },
                );
                recs.push(TuningRecommendation {
                    category: "resolution_mismatch".into(),
                    title: "分辨率与设备尺寸优化建议".into(),
                    summary: summary_txt,
                    changes,
                    settings_patch: Value::Object(patch),
                });
            }
        }
    }

    // 2) Client Hardware Decoder Slowness / Overall Stutter (pixel-throughput bottleneck)
    if let Some(slow_sess) = rt.ipad_sessions.iter().find(|s| {
        let rtt = s.rtt_ms.unwrap_or(0);
        // Require real RTT buildup or frame drops so static/low-activity ScreenCaptureKit desktops
        // (naturally lower actual_fps) do not false-positive as a slow client decoder.
        let low_fps_saturated = s.actual_fps > 0.5
            && cfg_fps >= 30
            && s.actual_fps < (cfg_fps as f32) * 0.65
            && s.max_in_flight > 0
            && s.in_flight >= s.max_in_flight.saturating_sub(1)
            && (rtt >= 60 || s.dropped_frames >= 5);
        let usb_high_rtt = s.transport == "usb" && rtt >= 100;
        let low_bw_high_rtt = rtt >= 130 && s.actual_bitrate_kbps > 0 && s.actual_bitrate_kbps <= 6500;
        usb_high_rtt || low_bw_high_rtt || low_fps_saturated
    }) {
        let rtt = slow_sess.rtt_ms.unwrap_or(0);
        let mut changes = Vec::new();
        let mut patch = serde_json::Map::new();

        let nat_max = slow_sess.native_width.max(slow_sess.native_height);
        // Keep 2048px (1:1 Retina alignment for 2048x1536 iPads) unless decode RTT is severe (>=180ms);
        // shrinking 2048px -> 1920px saves only ~12% pixels while causing blurry non-integer scaling.
        let decode_edge = if rtt >= 180 { 1600 } else { 2048 };
        let target_edge = if nat_max > 0 {
            nat_max.min(decode_edge).max(1024) & !1
        } else {
            decode_edge
        };
        if cfg_hidpi > 1 {
            patch.insert("hidpi".into(), serde_json::json!(1));
            changes.push(TuningChange {
                key: "hidpi".into(),
                label: "HiDPI 缩放倍率".into(),
                current: format!("{cfg_hidpi}x"),
                recommended: "1x".into(),
                reason: "关闭 2× Retina 超采可立减 75% 客户端 H.264 宏块解码压力".into(),
            });
        }
        if cfg_edge == 0 || cfg_edge > target_edge {
            patch.insert("max_pixel_edge".into(), serde_json::json!(target_edge));
            changes.push(TuningChange {
                key: "max_pixel_edge".into(),
                label: "最大编码边长上限".into(),
                current: if cfg_edge == 0 {
                    "无限制".into()
                } else {
                    format!("{cfg_edge}px")
                },
                recommended: format!("{target_edge}px"),
                reason: format!("限制单帧解码像素上限至 {target_edge}px，缓解客户端解码排队"),
            });
        }
        let target_fps = if rtt >= 160 { 24 } else { 30 };
        if target_fps < cfg_fps {
            patch.insert("fps".into(), serde_json::json!(target_fps));
            changes.push(TuningChange {
                key: "fps".into(),
                label: "目标帧率".into(),
                current: format!("{cfg_fps} fps (实测 {:.1} fps)", slow_sess.actual_fps),
                recommended: format!("{target_fps} fps"),
                reason: "降低每秒解码帧数，避免旧设备或高负载场景持续积压卡顿".into(),
            });
        }
        if !rt.cfg_auto_max_in_flight {
            patch.insert("auto_max_in_flight".into(), serde_json::json!(true));
            changes.push(TuningChange {
                key: "auto_max_in_flight".into(),
                label: "在途帧流控".into(),
                current: format!("固定 {}", rt.cfg_max_in_flight),
                recommended: "自动 (Auto)".into(),
                reason: "由系统按解码 RTT 动态收紧在途帧窗口，防止画面越拖越卡".into(),
            });
        }

        if !changes.is_empty() {
            let summary_txt = format!(
                "检测到客户端解码或系统整体响应偏慢（通道 {} · RTT {}ms · 实测 {:.1}fps · 在途 {}/{}），单降码率效果有限，建议同步降低解码像素与帧率",
                slow_sess.transport.to_uppercase(),
                rtt,
                slow_sess.actual_fps,
                slow_sess.in_flight,
                slow_sess.max_in_flight
            );
            let node = if slow_sess.transport == "usb" {
                "usb_transport"
            } else {
                "wifi_transport"
            };
            push_evidence(
                evidence_map,
                node,
                DiagnosticEvidence {
                    kind: "live_state",
                    severity: Severity::Warn,
                    event_id: None,
                    summary: format!("检测到客户端解码偏慢或系统整体卡顿（RTT {rtt}ms）"),
                    detail: summary_txt.clone(),
                    remediation: "点击上方「一键应用建议配置」降低单帧像素上限与帧率以减轻解码压力。".into(),
                    source_hint: "src/diagnostics.rs".into(),
                    count: 1,
                },
            );
            recs.push(TuningRecommendation {
                category: "client_decode_slow".into(),
                title: "客户端解码偏慢 / 整体卡顿降载建议".into(),
                summary: summary_txt,
                changes,
                settings_patch: Value::Object(patch),
            });
        }
    }

    // 3) Wi-Fi Network Congestion Quantitative Tuning
    let (_total_frames, drop_ratio, drop_tier) = compute_drop_congestion(rt);
    let max_wifi_rtt = rt
        .ipad_sessions
        .iter()
        .filter(|s| s.transport != "usb")
        .filter_map(|s| s.rtt_ms)
        .max()
        .unwrap_or(0);
    let rtt_tier = if max_wifi_rtt >= 220 {
        2u32
    } else if max_wifi_rtt >= 130 {
        1u32
    } else {
        0u32
    };
    let eff_tier = rt.max_abr_tier.max(drop_tier).max(rtt_tier).min(4);

    if eff_tier > 0 {
        let mut changes = Vec::new();
        let mut patch = serde_json::Map::new();
        let abr_t = crate::abr::AbrTargets::compute(eff_tier as u8, cfg_fps, cfg_bitrate, cfg_edge);

        let measured_kbps = rt
            .ipad_sessions
            .iter()
            .filter(|s| s.actual_bitrate_kbps >= 1500)
            .map(|s| s.actual_bitrate_kbps)
            .min();
        let raw_rec_br = if let Some(kbps) = measured_kbps {
            let safe_from_measured = ((kbps as f64 / 1000.0) * 0.80).round().clamp(2.0, 60.0) as u32;
            abr_t.bitrate_mbps.min(safe_from_measured)
        } else {
            abr_t.bitrate_mbps
        };
        let rec_bitrate = snap_nice_bitrate(raw_rec_br.clamp(2, cfg_bitrate.saturating_sub(2).max(2)));
        if rec_bitrate < cfg_bitrate {
            patch.insert("bitrate_mbps".into(), serde_json::json!(rec_bitrate));
            changes.push(TuningChange {
                key: "bitrate_mbps".into(),
                label: "iPad 目标码率".into(),
                current: format!("{cfg_bitrate} Mbps"),
                recommended: format!("{rec_bitrate} Mbps"),
                reason: format!(
                    "按当前拥塞档位 T{eff_tier}{} 计算的安全稳态码率，减少局域网排队丢帧",
                    measured_kbps
                        .map(|k| format!(" 与实测吞吐 {:.1} Mbps×80%", k as f64 / 1000.0))
                        .unwrap_or_default()
                ),
            });
        }

        if eff_tier >= 2 || drop_ratio >= 0.12 {
            let rec_fps = snap_nice_fps(abr_t.fps.min(if cfg_fps >= 60 { 30 } else { 24 }));
            if rec_fps < cfg_fps {
                patch.insert("fps".into(), serde_json::json!(rec_fps));
                changes.push(TuningChange {
                    key: "fps".into(),
                    label: "iPad 目标帧率".into(),
                    current: format!("{cfg_fps} fps"),
                    recommended: format!("{rec_fps} fps"),
                    reason: format!(
                        "丢帧率 {:.1}% / 拥塞档位 T{eff_tier}，降低帧率可显著降低突发带宽尖峰",
                        drop_ratio * 100.0
                    ),
                });
            }
        }

        if !rt.cfg_adaptive_quality && rt.cfg_fps > 0 {
            patch.insert("adaptive_quality".into(), serde_json::json!(true));
            changes.push(TuningChange {
                key: "adaptive_quality".into(),
                label: "自适应画质 (ABR)".into(),
                current: "关闭".into(),
                recommended: "开启".into(),
                reason: "弱网波动时可无闪屏平滑降码率保流畅，网络恢复后自动回升".into(),
            });
        }

        if !rt.cfg_auto_max_in_flight && rt.cfg_max_in_flight > 3 {
            patch.insert("auto_max_in_flight".into(), serde_json::json!(true));
            changes.push(TuningChange {
                key: "auto_max_in_flight".into(),
                label: "在途帧流控".into(),
                current: format!("固定 {}", rt.cfg_max_in_flight),
                recommended: "自动 (Auto)".into(),
                reason: "固定高在途帧在弱网下会放大缓冲膨胀延迟，改为自动流控可即时止损".into(),
            });
        }

        if eff_tier >= 3 {
            if cfg_hidpi > 1 {
                patch.insert("hidpi".into(), serde_json::json!(1));
                changes.push(TuningChange {
                    key: "hidpi".into(),
                    label: "HiDPI 缩放倍率".into(),
                    current: format!("{cfg_hidpi}x"),
                    recommended: "1x".into(),
                    reason: "重度弱网下关闭 2× 超采可大幅减少单帧体积".into(),
                });
            }
            if cfg_edge == 0 || cfg_edge > 1600 {
                patch.insert("max_pixel_edge".into(), serde_json::json!(1600));
                changes.push(TuningChange {
                    key: "max_pixel_edge".into(),
                    label: "最大编码边长上限".into(),
                    current: if cfg_edge == 0 {
                        "无限制".into()
                    } else {
                        format!("{cfg_edge}px")
                    },
                    recommended: "1600px".into(),
                    reason: "重度拥塞时收敛分辨率上限，优先保证画面连续不卡死".into(),
                });
            }
        }

        if !changes.is_empty() {
            let tier_label = if eff_tier == rt.max_abr_tier {
                format!("ABR 档位 T{eff_tier}")
            } else {
                format!("ABR 档位 T{} · 拥塞等级 T{eff_tier}", rt.max_abr_tier)
            };
            recs.push(TuningRecommendation {
                category: "network_congestion".into(),
                title: "iPad 弱网拥塞定量调优建议".into(),
                summary: format!(
                    "检测到传输拥塞（{tier_label} · 丢帧 {} 帧{}{}），已基于当前吞吐计算安全目标参数",
                    rt.total_dropped_frames,
                    if drop_ratio >= 0.01 {
                        format!(" / {:.1}%", drop_ratio * 100.0)
                    } else {
                        String::new()
                    },
                    if max_wifi_rtt > 0 {
                        format!(" · RTT {max_wifi_rtt}ms")
                    } else {
                        String::new()
                    }
                ),
                changes,
                settings_patch: Value::Object(patch),
            });
        }
    }

    // 4) Browser Player Decode / Memory Pressure (`mse_stall`, `quota_exceeded`, `tab_crash`)
    let mut has_browser_mem_pressure = false;
    let mut has_browser_decode_stall = false;
    for ev in trace_events {
        let ts_ms = ev.get("ts_unix_ms").and_then(Value::as_u64).unwrap_or(0);
        if ts_ms > 0 && ts_ms < recent_cutoff_ms {
            continue;
        }
        let name = ev.get("event").and_then(Value::as_str).unwrap_or("");
        if matches!(name, "quota_exceeded" | "tab_crash") {
            has_browser_mem_pressure = true;
        } else if name == "mse_stall" {
            has_browser_decode_stall = true;
        }
    }
    for cev in client_events {
        if cev.ts_ms > 0 && cev.ts_ms < recent_cutoff_ms {
            continue;
        }
        if matches!(cev.kind.as_str(), "quota_exceeded" | "tab_crash") {
            has_browser_mem_pressure = true;
        } else if cev.kind == "mse_stall" {
            has_browser_decode_stall = true;
        }
    }

    if has_browser_mem_pressure || has_browser_decode_stall {
        let w_fps = if rt.cfg_web_fps > 0 { rt.cfg_web_fps } else { 30 };
        let w_br = if rt.cfg_web_bitrate_mbps > 0 {
            rt.cfg_web_bitrate_mbps
        } else {
            16
        };
        let w_hidpi = if rt.cfg_web_hidpi > 0 {
            rt.cfg_web_hidpi
        } else {
            1
        };
        let w_edge = rt.cfg_web_max_pixel_edge;

        let mut changes = Vec::new();
        let mut patch = serde_json::Map::new();

        let rec_w_br = snap_nice_bitrate(if has_browser_mem_pressure { 6 } else { 8 });
        if rec_w_br < w_br {
            patch.insert("web_bitrate_mbps".into(), serde_json::json!(rec_w_br));
            changes.push(TuningChange {
                key: "web_bitrate_mbps".into(),
                label: "网页副屏码率".into(),
                current: format!("{w_br} Mbps"),
                recommended: format!("{rec_w_br} Mbps"),
                reason: "降低浏览器 MSE 缓冲占用，减少 QuotaExceeded 与内存溢出重载".into(),
            });
        }
        let rec_w_fps = if has_browser_mem_pressure { 24 } else { 30 };
        if rec_w_fps < w_fps {
            patch.insert("web_fps".into(), serde_json::json!(rec_w_fps));
            changes.push(TuningChange {
                key: "web_fps".into(),
                label: "网页副屏帧率".into(),
                current: format!("{w_fps} fps"),
                recommended: format!("{rec_w_fps} fps"),
                reason: "降低浏览器解码帧率，缓解解码停滞（mse_stall）".into(),
            });
        }
        if w_hidpi > 1 {
            patch.insert("web_hidpi".into(), serde_json::json!(1));
            changes.push(TuningChange {
                key: "web_hidpi".into(),
                label: "网页副屏 HiDPI".into(),
                current: format!("{w_hidpi}x"),
                recommended: "1x".into(),
                reason: "关闭网页 2× 超采可显著降低浏览器显存/解码内存占用".into(),
            });
        }
        let target_w_edge = if has_browser_mem_pressure { 1600 } else { 1920 };
        if w_edge == 0 || w_edge > target_w_edge {
            patch.insert("web_max_pixel_edge".into(), serde_json::json!(target_w_edge));
            changes.push(TuningChange {
                key: "web_max_pixel_edge".into(),
                label: "网页最大编码边长".into(),
                current: if w_edge == 0 {
                    "无限制".into()
                } else {
                    format!("{w_edge}px")
                },
                recommended: format!("{target_w_edge}px"),
                reason: "限制网页解码分辨率上限，避免移动端 Safari/Chrome 内存崩溃".into(),
            });
        }

        if !changes.is_empty() {
            recs.push(TuningRecommendation {
                category: "browser_decode_pressure".into(),
                title: "浏览器解码 / 内存压力优化建议".into(),
                summary: if has_browser_mem_pressure {
                    "检测到浏览器缓冲区超限或标签页崩溃重载，建议降低网页副屏码率与分辨率上限".into()
                } else {
                    "检测到浏览器 MSE 解码停滞（mse_stall），建议适度下调网页副屏帧率与码率".into()
                },
                changes,
                settings_patch: Value::Object(patch),
            });
        }
    }

    // 5) Wi-Fi Video Frame Write-Timeout Disconnects (`IDIS-3107` -> `wifi_send_timeout_secs`)
    // Strictly bound by `LogCode::WifiVideoSendFailed` (`IDIS-3107`) — never raw substring scan.
    let cur_wifi_timeout = if rt.cfg_wifi_send_timeout_secs > 0 {
        rt.cfg_wifi_send_timeout_secs.clamp(
            crate::user_config::MIN_WIFI_SEND_TIMEOUT_SECS as u32,
            crate::user_config::MAX_WIFI_SEND_TIMEOUT_SECS as u32,
        )
    } else {
        crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS as u32
    };
    let mut wifi_timeout_total_hits = 0usize;
    let mut wifi_timeout_recent_hits = 0usize;
    let mut max_observed_timeout_secs = 0u32;
    let mut has_legacy_untagged_timeout = false;
    for entry in logs {
        let code = entry
            .event_id
            .as_deref()
            .and_then(LogCode::from_code_str)
            .or_else(|| LogCode::extract_from_message(&entry.message));
        if code != Some(LogCode::WifiVideoSendFailed) {
            continue;
        }
        let Some(obs_secs) = parse_wifi_send_timeout_evidence(&entry.message) else {
            continue;
        };
        wifi_timeout_total_hits += 1;
        let is_recent = entry.ts == 0 || entry.ts >= recent_cutoff_secs;
        if is_recent {
            wifi_timeout_recent_hits += 1;
        }
        if obs_secs > 0 {
            max_observed_timeout_secs = max_observed_timeout_secs.max(obs_secs);
        } else {
            has_legacy_untagged_timeout = true;
        }
    }

    if wifi_timeout_total_hits > 0 {
        // Effective timeout threshold that failed: if all matched logs were legacy untagged
        // `EAGAIN / os error 35` messages, treat the failed threshold as `DEFAULT_WIFI_SEND_TIMEOUT_SECS`
        // (8s) so adjusting to >=12s converges cleanly in 1 click without re-triggering.
        let failed_threshold = if max_observed_timeout_secs > 0 {
            max_observed_timeout_secs
        } else if has_legacy_untagged_timeout {
            crate::user_config::DEFAULT_WIFI_SEND_TIMEOUT_SECS as u32
        } else {
            cur_wifi_timeout
        };

        // Recommend stepping up only if the user has NOT already raised `wifi_send_timeout_secs`
        // above the threshold that actually timed out (guarantees 1-click convergence).
        if cur_wifi_timeout <= failed_threshold && cur_wifi_timeout < 20 {
            let rec_timeout: u32 = if cur_wifi_timeout < 12 {
                12
            } else if cur_wifi_timeout < 15 {
                15
            } else {
                20
            };
            if wifi_timeout_recent_hits == 0 {
                // Even if the disconnect happened >15 minutes ago (still in log ring buffer),
                // surface a clear actionable warning until the user raises the timeout threshold.
                push_evidence(
                    evidence_map,
                    "wifi_transport",
                    DiagnosticEvidence {
                        kind: "live_state",
                        severity: Severity::Warn,
                        event_id: Some("IDIS-3107".into()),
                        summary: format!(
                            "本轮运行期间发生 {wifi_timeout_total_hits} 次 Wi-Fi 帧写出超时断连（当前阈值 {cur_wifi_timeout}s）"
                        ),
                        detail: format!(
                            "单帧写出阻塞超过 {failed_threshold}s 后触发断连保护，当前「Wi-Fi 写超时断连容忍」仍为 {cur_wifi_timeout}s，遇到同类无线抖动仍可能断连。"
                        ),
                        remediation: format!(
                            "点击下方「一键应用建议」或在「全局配置 → Wi-Fi 写超时断连容忍」调高至 {rec_timeout} 秒（即时生效）。"
                        ),
                        source_hint: "src/transport/wifi.rs".into(),
                        count: wifi_timeout_total_hits,
                    },
                );
            }
            let mut patch = serde_json::Map::new();
            patch.insert("wifi_send_timeout_secs".into(), serde_json::json!(rec_timeout));
            recs.push(TuningRecommendation {
                category: "wifi_send_timeout".into(),
                title: "Wi-Fi 瞬断写超时断连容忍调优建议".into(),
                summary: format!(
                    "检测到 {wifi_timeout_total_hits} 次 Wi-Fi 单帧写出超时断连（IDIS-3107，当前阈值 {cur_wifi_timeout}s），建议适当放宽写超时以吸收 5~10 秒级 Wi-Fi 漫游或休眠抖动"
                ),
                changes: vec![TuningChange {
                    key: "wifi_send_timeout_secs".into(),
                    label: "Wi-Fi 写超时断连容忍".into(),
                    current: format!("{cur_wifi_timeout}s"),
                    recommended: format!("{rec_timeout}s"),
                    reason: format!(
                        "将单帧 TCP 写出超时（SO_SNDTIMEO）从 {cur_wifi_timeout}s 放宽至 {rec_timeout}s，减少短时 Wi-Fi 抖动触发主动踢断（修改后立即对当前连接生效）"
                    ),
                }],
                settings_patch: Value::Object(patch),
            });
        }
    }

    recs
}

fn edge_dominates(from_sev: Severity, from_rank: u8, to_sev: Severity, to_rank: u8) -> bool {
    from_sev >= Severity::Warn
        && to_sev >= Severity::Warn
        && (from_sev > to_sev || (from_sev == to_sev && from_rank < to_rank))
}

fn compute_causal_attribution(
    node_status: &HashMap<&'static str, Severity>,
) -> HashMap<&'static str, Vec<&'static str>> {
    let rank_lookup: HashMap<&'static str, u8> =
        GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
    let mut caused_by_map: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
    for edge in GRAPH_EDGES {
        let from_sev = node_status.get(edge.from).copied().unwrap_or(Severity::Ok);
        let to_sev = node_status.get(edge.to).copied().unwrap_or(Severity::Ok);
        let from_rank = rank_lookup.get(edge.from).copied().unwrap_or(u8::MAX);
        let to_rank = rank_lookup.get(edge.to).copied().unwrap_or(u8::MAX);
        if edge_dominates(from_sev, from_rank, to_sev, to_rank) {
            caused_by_map.entry(edge.to).or_default().push(edge.from);
        }
    }
    caused_by_map
}

fn classify_browser_fault(kind: &str) -> (Severity, &'static str, &'static str, &'static str) {
    match kind {
        "mse_unsupported" => (
            Severity::Error,
            "浏览器不支持 MSE/fMP4 视频播放",
            "请更换最新版 Chrome / Edge / Safari 浏览器打开观看页。",
            "src/web/viewer.html",
        ),
        "codec_unsupported" => (
            Severity::Error,
            "浏览器不支持当前 H.264 编码配置",
            "尝试升级浏览器或切换画质档位后重新连接。",
            "src/web/viewer.html",
        ),
        "mse_error" | "sourcebuffer_error" => (
            Severity::Error,
            "浏览器 MSE 解码器 / SourceBuffer 报错",
            "点击观看页「重连画面」或刷新页面；若持续出现请提交 Issue。",
            "src/web/viewer.html",
        ),
        "mse_stall" => (
            Severity::Warn,
            "浏览器 MSE 播放出现缓冲断层、时钟漂移或解码停滞",
            "常见于静止桌面或弱网丢帧；播放器已自动尝试跳帧追平，若仍卡顿请点「重连画面」。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "quota_exceeded" => (
            Severity::Warn,
            "浏览器视频解码缓冲区触达配额上限（已自动尝试清理恢复）",
            "降低网页画质/码率或刷新标签页释放浏览器内存。",
            "src/web/viewer.html",
        ),
        "pip_error" => (
            Severity::Warn,
            "画中画 (PiP) 弹出或推流切换失败",
            "确认浏览器允许画中画且处于非省电状态，或改用「预览窗」打开。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "pip_black_frame" => (
            Severity::Warn,
            "画中画浮窗已打开但无解码画面或解码长期停滞",
            "确认目标窗口未最小化且有画面刷新；可点击顶部「关闭画中画」后重开或改用「预览窗」。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "pip_close_failed" => (
            Severity::Warn,
            "关闭画中画时浏览器退出超时或拒绝，已触发强制拆除",
            "若系统画中画浮窗仍残留在桌面，可点击浮窗右上角 × 或刷新当前标签页。",
            "web-ui/src/player/directPipController.mjs",
        ),
        "ws_error" => (
            Severity::Warn,
            "浏览器 WebSocket 视频流连接异常断开",
            "检查局域网连通性与观看口令是否变更，点击「重连画面」恢复。",
            "src/web/viewer.html",
        ),
        "p2p_ice_failed" => (
            Severity::Warn,
            "浏览器 WebRTC P2P 连接建立失败（已自动回退直连）",
            "局域网可能屏蔽了 P2P，可在「显示与手势 → 进阶调优」关闭 P2P。",
            "src/web/viewer.html",
        ),
        "api_error" => (
            Severity::Warn,
            "管理端 API 请求返回错误或网络中断",
            "检查主机 idis 进程是否在线、登录态是否有效后重试。",
            "web-ui/src/api.ts",
        ),
        "js_error" => (
            Severity::Error,
            "前端页面出现 JavaScript 运行时异常",
            "刷新页面重试，并建议点击「一键提 GitHub Issue」反馈堆栈摘要。",
            "web-ui/src/App.tsx",
        ),
        "tab_crash" => (
            Severity::Error,
            "检测到浏览器标签页上次疑似崩溃或内存溢出被系统重载",
            "常见于移动端 Safari / Chrome 长时间观看高码率画面触发内存上限，建议适当降低网页分辨率或码率后重试。",
            "src/web/viewer.html",
        ),
        _ => (
            Severity::Warn,
            "浏览器端上报异常事件",
            "尝试刷新页面或点击「重连画面」，若持续复现请反馈给开发者。",
            "src/web/viewer.html",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_feedback_and_issue_url(
    symptom: DiagnosticSymptom,
    overall_status: Severity,
    summary: &str,
    rt: &RuntimeDiagnosticInput,
    nodes: &[DiagnosticNodeResult],
    root_cause_ids: &[String],
    downstream_ids: &[String],
    recommended_tuning: &[TuningRecommendation],
    log_count: usize,
    event_count: usize,
    client_event_count: usize,
) -> (String, String, String) {
    let node_by_id: HashMap<&str, &DiagnosticNodeResult> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let top_root_label = root_cause_ids
        .first()
        .and_then(|id| node_by_id.get(id.as_str()))
        .map(|n| n.label.as_str());

    let issue_title = match top_root_label {
        Some(lbl) => format!(
            "[自检反馈] {} — 疑似根因：{} (v{})",
            symptom.label_zh(),
            lbl,
            rt.version
        ),
        None => format!("[问题反馈] {} (v{})", symptom.label_zh(), rt.version),
    };

    let mut md = String::new();
    md.push_str("### 问题现象\n");
    md.push_str(&format!("- 反馈分类：{}\n", symptom.label_zh()));
    md.push_str(&format!(
        "- 自检结论：[{}] {}\n",
        overall_status.zh_label(),
        summary
    ));
    md.push_str("- 补充描述：（请在此简述你刚才的操作步骤与看到的现象）\n\n");

    md.push_str("### 环境信息（已自动脱敏）\n");
    md.push_str(&format!(
        "- 版本与平台：`idis v{}` · `{}/{}` · 运行 `{}s`\n",
        rt.version, rt.os, rt.arch, rt.uptime_secs
    ));
    md.push_str(&format!(
        "- 运行态：iPad 在线 `{}` · 网页观众 `{}/{}` · 省电 `{}` · 远程控屏 `{}` · 锁屏 `{}`\n",
        rt.active_ipad_sessions,
        rt.active_web_viewers,
        rt.max_web_viewers,
        if rt.low_power { "开" } else { "关" },
        if rt.allow_input { "开" } else { "关" },
        if rt.host_screen_locked { "是" } else { "否" },
    ));
    md.push_str(&format!(
        "- 分析范围：近期 {} 秒（扫描日志 {} 条 / 运行事件 {} 条 / 前端事件 {} 条）\n\n",
        RECENT_WINDOW_SECS, log_count, event_count, client_event_count
    ));

    if !root_cause_ids.is_empty() {
        md.push_str("### 疑似根因定位\n");
        for id in root_cause_ids.iter().take(4) {
            if let Some(n) = node_by_id.get(id.as_str()) {
                md.push_str(&format!(
                    "- **{}**（{}）\n",
                    n.label,
                    n.status.zh_label(),
                ));
                for ev in n.evidence.iter().take(3) {
                    md.push_str(&format!(
                        "  - [{}×{}] {} — `{}`\n",
                        ev.severity.zh_label(),
                        ev.count,
                        ev.summary,
                        truncate_chars(&scrub_text(&ev.detail), 120)
                    ));
                }
            }
        }
        md.push('\n');
    }

    if !downstream_ids.is_empty() {
        md.push_str("### 连带受影响模块\n");
        for id in downstream_ids.iter().take(4) {
            if let Some(n) = node_by_id.get(id.as_str()) {
                let causes: Vec<&str> = n
                    .caused_by
                    .iter()
                    .filter_map(|cid| node_by_id.get(cid.as_str()).map(|x| x.label.as_str()))
                    .collect();
                md.push_str(&format!(
                    "- **{}**（由 `{}` 引发）\n",
                    n.label,
                    causes.join("` / `"),
                ));
            }
        }
        md.push('\n');
    }

    if !recommended_tuning.is_empty() {
        md.push_str("### 自检定量调优建议\n");
        for rec in recommended_tuning.iter().take(4) {
            md.push_str(&format!("- **{}**：{}\n", rec.title, rec.summary));
            for ch in rec.changes.iter().take(4) {
                md.push_str(&format!(
                    "  - {}：`{}` → `{}`（{}）\n",
                    ch.label, ch.current, ch.recommended, ch.reason
                ));
            }
        }
        md.push('\n');
    }

    if let Some(ref crash) = rt.last_crash {
        if !crash.backtrace.is_empty() {
            let kind_title = if crash.kind == "macos_ips" {
                format!(
                    "macOS 原生崩溃 ({})",
                    crash.signal.as_deref().unwrap_or("signal")
                )
            } else {
                "Rust Panic".to_string()
            };
            md.push_str(&format!("### 最近崩溃调用栈（{kind_title} · 已脱敏）\n```text\n"));
            for frame in crash.backtrace.iter().take(10) {
                md.push_str(&truncate_chars(&scrub_text(frame), 130));
                md.push('\n');
            }
            md.push_str("```\n\n");
        }
    }

    md.push_str("> 本报告由 idis 内置自检图谱生成，已自动脱敏网络地址、口令与本机路径。\n");

    let clean_md = scrub_text(&md);
    let url_body = if clean_md.chars().count() > MAX_ISSUE_BODY_CHARS {
        let mut trimmed = truncate_chars(&clean_md, MAX_ISSUE_BODY_CHARS);
        trimmed.push_str("\n\n...(正文已截断，完整报告已自动复制到剪贴板，可直接粘贴补充)");
        trimmed
    } else {
        clean_md.clone()
    };

    let labels = if overall_status >= Severity::Warn {
        "bug,diagnostics"
    } else {
        "question,diagnostics"
    };
    let issue_url = format!(
        "{GITHUB_NEW_ISSUE_BASE}?title={}&labels={}&body={}",
        percent_encode_uri(&issue_title),
        percent_encode_uri(labels),
        percent_encode_uri(&url_body),
    );

    (issue_title, clean_md, issue_url)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knowledge_graph_integrity_is_valid() {
        let mut ids = HashSet::new();
        for n in GRAPH_NODES {
            assert!(ids.insert(n.id), "duplicate node id: {}", n.id);
            assert!(!n.source_files.is_empty(), "node {} missing source_files", n.id);
            assert!(n.layer <= 2, "node {} layer must be 0..=2", n.id);
        }
        for e in GRAPH_EDGES {
            assert!(ids.contains(e.from), "dangling edge.from: {}", e.from);
            assert!(ids.contains(e.to), "dangling edge.to: {}", e.to);
            assert_ne!(e.from, e.to, "self-loop edge on {}", e.from);
        }
        for entry in crate::log_events::CATALOG {
            if let Some(diag) = &entry.diagnostic {
                assert!(
                    ids.contains(diag.node_id),
                    "catalog event {} points to unknown node: {}",
                    entry.id,
                    diag.node_id
                );
            }
        }
    }

    #[test]
    fn direct_event_id_binds_knowledge_graph_without_substring_matching() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            ..Default::default()
        };
        // Intentionally use completely arbitrary reworded text that matches ZERO legacy substrings:
        // direct `event_id` binding must still attribute `web_stream` (IDIS-3206) and `permissions` -> `input_gestures` (IDIS-3401).
        let logs = vec![
            LogEntry {
                ts: now - 3,
                level: "WARN".into(),
                target: "idis::events".into(),
                event_id: Some("IDIS-3206".into()),
                message: "[IDIS-3206] completely reworded tls warning".into(),
            },
            LogEntry {
                ts: now - 2,
                level: "WARN".into(),
                target: "idis::events".into(),
                event_id: Some("IDIS-3401".into()),
                message: "[IDIS-3401] completely reworded input drop".into(),
            },
        ];
        let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &logs, &[]);
        assert_eq!(report.overall_status, Severity::Warn);
        assert!(
            report.root_cause_ids.contains(&"web_stream".to_string()),
            "IDIS-3206 must directly bind web_stream: {:?}",
            report.root_cause_ids
        );
        assert!(
            report.root_cause_ids.contains(&"permissions".to_string()),
            "IDIS-3401 also_implicates must surface permissions root cause: {:?}",
            report.root_cause_ids
        );
        assert!(
            report.downstream_ids.contains(&"input_gestures".to_string()),
            "IDIS-3401 must mark input_gestures downstream of permissions: {:?}",
            report.downstream_ids
        );
        let ws_node = report.nodes.iter().find(|n| n.id == "web_stream").unwrap();
        assert_eq!(ws_node.evidence[0].event_id.as_deref(), Some("IDIS-3206"));

        // Plain uncoded text without `event_id` or `[IDIS-XXXX]` must NOT trigger substring matches.
        let uncoded = vec![LogEntry {
            ts: now - 1,
            level: "WARN".into(),
            target: "idis::web::routes".into(),
            event_id: None,
            message: "TLS initialization failed without event code".into(),
        }];
        let r_uncoded = analyze_at(now, DiagnosticSymptom::Auto, &rt, &uncoded, &[]);
        assert_eq!(r_uncoded.overall_status, Severity::Ok);
        assert!(r_uncoded.root_cause_ids.is_empty());
    }

    #[test]
    fn causal_attribution_separates_root_cause_from_downstream() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: false,
            ..Default::default()
        };
        let logs = vec![
            LogEntry {
                ts: now - 10,
                level: "ERROR".into(),
                target: "idis::events".into(),
                event_id: Some("IDIS-2202".into()),
                message: "[IDIS-2202] failed to start display capture/encoder: denied".into(),
            },
            LogEntry {
                ts: now - 5,
                level: "WARN".into(),
                target: "idis::events".into(),
                event_id: Some("IDIS-3203".into()),
                message: "[IDIS-3203] Standalone capture backend terminated unexpectedly".into(),
            },
        ];
        let report = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt, &logs, &[]);
        assert_eq!(report.overall_status, Severity::Error);
        assert!(
            report.root_cause_ids.contains(&"permissions".to_string()),
            "permissions must be identified as root cause: {:?}",
            report.root_cause_ids
        );
        assert!(
            report.downstream_ids.contains(&"capture_macos".to_string()),
            "capture_macos must be attributed as downstream of permissions: {:?}",
            report.downstream_ids
        );
        assert!(
            report.downstream_ids.contains(&"web_stream".to_string()),
            "web_stream must be attributed as downstream of capture_macos: {:?}",
            report.downstream_ids
        );
        assert!(report.issue_url.starts_with(GITHUB_NEW_ISSUE_BASE));
        assert!(report.feedback_markdown.contains("系统权限门禁"));
        assert!(
            !report.feedback_markdown.contains("涉及代码")
                && !report.feedback_markdown.contains("定位代码")
                && !report.feedback_markdown.contains("src/platform/macos.rs"),
            "self-check feedback_markdown must not expose source code locations:\n{}",
            report.feedback_markdown
        );
    }

    #[test]
    fn stale_logs_beyond_window_do_not_trigger_false_red_alert() {
        let now = 1_700_005_000u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            ..Default::default()
        };
        let old_logs = vec![LogEntry {
            ts: now - 1800, // 30 minutes ago
            level: "ERROR".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-2301".into()),
            message: "[IDIS-2301] FFmpeg capture process exited unexpectedly".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &old_logs, &[]);
        assert_eq!(report.overall_status, Severity::Info);
        assert!(report.root_cause_ids.is_empty());
    }

    #[test]
    fn feedback_report_and_issue_url_scrub_all_pii() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.3".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            config_corrupt: true,
            config_parse_error: Some(
                "failed to parse /Users/alice/secret.yaml with token=supersecret99 from 192.168.1.42".into(),
            ),
            ..Default::default()
        };
        let logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-1202".into()),
            message: "[IDIS-1202] Failed viewer passcode attempt from 100.88.12.34 fp:aabbccddeeff0011".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &logs, &[]);
        for secret in ["alice", "supersecret99", "192.168.1.42", "100.88.12.34", "aabbccddeeff0011"] {
            assert!(
                !report.feedback_markdown.contains(secret),
                "feedback_markdown leaked PII `{secret}`:\n{}",
                report.feedback_markdown
            );
            assert!(
                !report.issue_url.contains(secret),
                "issue_url leaked PII `{secret}`"
            );
        }
    }

    #[test]
    fn browser_player_causal_attribution_distinguishes_root_cause_and_downstream() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            ..Default::default()
        };

        // Case 1: Standalone browser MSE error -> browser_player is root_cause
        let client_events = vec![ClientDiagnosticEvent {
            ts_ms: (now - 3) * 1000,
            kind: "mse_error".into(),
            summary: "MSE SourceBuffer appendBuffer 失败".into(),
            detail: "QuotaExceededError on /Users/alice/app".into(),
        }];
        let r1 = analyze_at_with_client_events(
            now,
            DiagnosticSymptom::BlackScreen,
            &rt,
            &[],
            &[],
            &client_events,
        );
        assert_eq!(r1.nodes.len(), 13);
        assert_eq!(r1.analyzed_client_event_count, 1);
        assert!(
            r1.root_cause_ids.contains(&"browser_player".to_string()),
            "standalone browser fault must be root_cause: {:?}",
            r1.root_cause_ids
        );
        assert!(!r1.feedback_markdown.contains("alice"));

        // Case 2: Backend web_stream error + viewer trace mse_error -> web_stream is root_cause, browser_player is downstream
        let backend_logs = vec![LogEntry {
            ts: now - 4,
            level: "ERROR".into(),
            target: "idis::web::mod".into(),
            event_id: Some("IDIS-3201".into()),
            message: "[IDIS-3201] Web viewer listener failed to bind".into(),
        }];
        let trace_events = vec![serde_json::json!({
            "ts_unix_ms": (now - 2) * 1000,
            "cat": "browser_fault",
            "event": "ws_error",
            "data": {"code": 1006}
        })];
        let r2 = analyze_at_with_client_events(
            now,
            DiagnosticSymptom::CannotConnect,
            &rt,
            &backend_logs,
            &trace_events,
            &[],
        );
        assert!(
            r2.root_cause_ids.contains(&"web_stream".to_string()),
            "web_stream should be root cause: {:?}",
            r2.root_cause_ids
        );
        assert!(
            r2.downstream_ids.contains(&"browser_player".to_string()),
            "browser_player should be downstream of web_stream: {:?}",
            r2.downstream_ids
        );
    }

    #[test]
    fn crash_record_round_trip_and_pii_redaction() {
        let dir = std::env::temp_dir().join(format!(
            "idis-crash-test-{}",
            std::process::id()
        ));
        let path = dir.join("last-crash.log");
        let _ = std::fs::remove_file(&path);

        write_crash_record_to(
            &path,
            "/Users/bob/src/session/mod.rs:42",
            "panic in /Users/bob/project token=secret123 192.168.1.99",
        );
        let loaded = read_last_crash_record(&path).expect("crash record should load");
        assert!(!loaded.message.contains("bob"));
        assert!(!loaded.message.contains("secret123"));
        assert!(!loaded.message.contains("192.168.1.99"));
        assert!(!loaded.location.contains("bob"));
        assert!(loaded.location.contains("src/session/mod.rs:42"));

        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            last_crash: Some(loaded),
            ..Default::default()
        };
        let report = analyze_at(1_700_000_500, DiagnosticSymptom::Auto, &rt, &[], &[]);
        assert!(report.has_crash_record);
        assert_eq!(report.overall_status, Severity::Error);
        assert!(report.root_cause_ids.contains(&"config_lifecycle".to_string()));
        assert!(report.feedback_markdown.contains("进程崩溃"));

        clear_last_crash_record(&path);
        assert!(read_last_crash_record(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rust_backtrace_and_macos_ips_crash_parsing_attribution_and_dismissal() {
        // 1) Rust backtrace skips panic-hook boilerplate & scrubs PII
        let raw_bt = "\
   0: std::backtrace::Backtrace::force_capture
             at /rustc/hash/library/std/src/backtrace.rs:330:18
   1: idis::diagnostics::install_panic_hook::{{closure}}
             at /Users/alice/idis/src/diagnostics.rs:140:22
   2: std::panicking::rust_panic_with_hook
             at /rustc/hash/library/std/src/panicking.rs:800:13
   3: idis::web::ws_stream::handle_ws_stream
             at /Users/alice/idis/src/web/ws_stream.rs:1330:9
   4: idis::web::routes::handle_connection
             at /home/bob/work/src/web/routes.rs:1600:5
";
        let frames = parse_scrubbed_rust_backtrace(raw_bt);
        assert_eq!(frames.len(), 2, "boilerplate frames should be trimmed: {frames:?}");
        assert!(frames[0].contains("handle_ws_stream") && frames[0].contains("src/web/ws_stream.rs:1330:9"));
        assert!(!frames[0].contains("alice"));
        assert!(!frames[1].contains("bob"));

        let dir = std::env::temp_dir().join(format!("idis-ips-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let panic_path = dir.join("idis-last-crash.log");
        write_crash_record_with_backtrace(
            &panic_path,
            "/Users/alice/src/web/ws_stream.rs:1330:9",
            "index out of bounds",
            &frames,
        );
        let panic_rec = read_last_crash_record(&panic_path).expect("panic record with backtrace");
        assert_eq!(panic_rec.backtrace.len(), 2);
        assert_eq!(classify_crash_node(&panic_rec), "web_stream");

        // 2) macOS .ips native crash parsing + attribution to capture_macos + stack in markdown
        let ips_dir = dir.join("DiagnosticReports");
        std::fs::create_dir_all(&ips_dir).unwrap();
        let other_ips = ips_dir.join("Safari-2026-01-01.ips");
        std::fs::write(&other_ips, "{\"app_name\":\"Safari\"}\n{\"procName\":\"Safari\"}").unwrap();

        let idis_ips_content = r#"{"app_name":"idis","app_version":"0.5.6","bug_type":"309"}
{
  "procName": "idis",
  "app_version": "0.5.6",
  "cpuType": "ARM-64",
  "faultingThread": 0,
  "exception": {
    "type": "EXC_BAD_ACCESS",
    "signal": "SIGSEGV",
    "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000018 from /Users/carol/idis"
  },
  "termination": {
    "reasons": ["Namespace SIGNAL, Code 11 Segmentation fault: 11"]
  },
  "usedImages": [
    { "name": "libsystem_kernel.dylib", "path": "/usr/lib/system/libsystem_kernel.dylib" },
    { "name": "idis", "path": "/Users/carol/.local/bin/idis" },
    { "name": "ScreenCaptureKit", "path": "/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit" }
  ],
  "threads": [
    {
      "triggered": true,
      "frames": [
        { "imageIndex": 0, "symbol": "__pthread_kill", "symbolLocation": 8 },
        { "imageIndex": 1, "symbol": "id_macos_capture_start", "symbolLocation": 144 },
        { "imageIndex": 2, "symbol": "-[SCStream startCaptureWithCompletionHandler:]", "symbolLocation": 52 }
      ]
    }
  ]
}"#;
        let ips_path = ips_dir.join("idis-2026-12-06-104500.ips");
        std::fs::write(&ips_path, idis_ips_content).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let parsed = scan_macos_ips_reports_in(&ips_dir, now, 0).expect("must find & parse idis .ips");
        assert_eq!(parsed.kind, "macos_ips");
        assert_eq!(parsed.signal.as_deref(), Some("EXC_BAD_ACCESS (SIGSEGV)"));
        assert!(parsed.location.contains("id_macos_capture_start+144"), "got {}", parsed.location);
        assert!(!parsed.message.contains("carol"), "must scrub username in .ips message");
        assert_eq!(parsed.backtrace.len(), 3);
        assert_eq!(classify_crash_node(&parsed), "capture_macos");

        let rt = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            last_crash: Some(parsed),
            ..Default::default()
        };
        let report = analyze_at(now, DiagnosticSymptom::BlackScreen, &rt, &[], &[]);
        assert!(report.has_crash_record);
        assert_eq!(report.overall_status, Severity::Error);
        assert!(
            report.root_cause_ids.contains(&"capture_macos".to_string()),
            "native ScreenCaptureKit crash must attribute capture_macos: {:?}",
            report.root_cause_ids
        );
        assert!(report.feedback_markdown.contains("最近崩溃调用栈"));
        assert!(report.feedback_markdown.contains("id_macos_capture_start+144"));
        assert!(!report.feedback_markdown.contains("carol"));

        // 3) Dismissing crash suppresses older .ips reports without deleting the system .ips file!
        clear_last_crash_record(&panic_path);
        let dismissed = read_crash_dismissed_ts(&panic_path);
        assert!(dismissed >= now.saturating_sub(2));
        assert!(
            scan_macos_ips_reports_in(&ips_dir, now, dismissed + 1).is_none(),
            "dismissed .ips must no longer re-trigger crash alert"
        );
        assert!(ips_path.exists(), "must never delete Apple's system .ips file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quantitative_tuning_covers_resolution_mismatch_slow_decode_network_and_browser() {
        let now = 1_700_000_500u64;

        // Case 1: iPad resolution oversampling (5120x2880 coded vs 2360x1640 native) + aspect mismatch
        let rt_res = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            active_ipad_sessions: 1,
            cfg_width: 2560,
            cfg_height: 1440,
            cfg_fps: 60,
            cfg_bitrate_mbps: 24,
            cfg_hidpi: 2,
            cfg_max_pixel_edge: 0,
            cfg_adaptive_quality: true,
            cfg_auto_max_in_flight: true,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "wifi".into(),
                native_width: 2360,
                native_height: 1640,
                logical_width: 2560,
                logical_height: 1440,
                coded_width: 5120,
                coded_height: 2880,
                hidpi: 2,
                frames_sent: 300,
                dropped_frames: 0,
                actual_fps: 60.0,
                actual_bitrate_kbps: 20000,
                ..Default::default()
            }],
            ..Default::default()
        };
        let r_res = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_res, &[], &[]);
        let res_rec = r_res
            .recommended_tuning
            .iter()
            .find(|r| r.category == "resolution_mismatch")
            .expect("must recommend resolution alignment for 3.8x oversampled iPad");
        assert_eq!(res_rec.settings_patch["hidpi"], 1);
        assert_eq!(res_rec.settings_patch["max_pixel_edge"], 2360);
        assert!(r_res.root_cause_ids.contains(&"virtual_display".to_string()));

        // Case 2: Slow client hardware decoder over USB (high RTT + low actual_fps)
        let rt_dec = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            active_ipad_sessions: 1,
            cfg_fps: 60,
            cfg_bitrate_mbps: 16,
            cfg_hidpi: 2,
            cfg_max_pixel_edge: 0,
            cfg_adaptive_quality: true,
            cfg_auto_max_in_flight: false,
            cfg_max_in_flight: 6,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "usb".into(),
                native_width: 2048,
                native_height: 1536,
                logical_width: 1024,
                logical_height: 768,
                coded_width: 2048,
                coded_height: 1536,
                hidpi: 2,
                frames_sent: 120,
                dropped_frames: 5,
                actual_fps: 22.0,
                actual_bitrate_kbps: 5000,
                in_flight: 6,
                max_in_flight: 6,
                auto_max_in_flight: false,
                abr_tier: 0,
                rtt_ms: Some(190),
            }],
            ..Default::default()
        };
        let r_dec = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_dec, &[], &[]);
        let dec_rec = r_dec
            .recommended_tuning
            .iter()
            .find(|r| r.category == "client_decode_slow")
            .expect("must detect slow USB client decoder");
        assert_eq!(dec_rec.settings_patch["hidpi"], 1);
        assert_eq!(dec_rec.settings_patch["max_pixel_edge"], 1600);
        assert_eq!(dec_rec.settings_patch["fps"], 24);
        assert_eq!(dec_rec.settings_patch["auto_max_in_flight"], true);
        let rt_dec_applied = RuntimeDiagnosticInput {
            cfg_hidpi: 1,
            cfg_max_pixel_edge: 1600,
            cfg_fps: 24,
            cfg_auto_max_in_flight: true,
            ..rt_dec
        };
        let r_dec2 = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_dec_applied, &[], &[]);
        assert!(
            !r_dec2.recommended_tuning.iter().any(|r| r.category == "client_decode_slow"),
            "client_decode_slow must converge in 1 click after applying its patch"
        );

        // Case 2b: Moderate RTT (<180ms) on a 2048x1536 iPad already aligned at max_pixel_edge=2048
        // must NOT nag the user to shrink 2048px -> 1920px (non-integer scaling blur for ~12% pixels);
        // and static low-RTT desktop with zero drops must NOT false-positive as client_decode_slow.
        let rt_2048_aligned = RuntimeDiagnosticInput {
            version: "0.6.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            active_ipad_sessions: 1,
            cfg_fps: 30,
            cfg_bitrate_mbps: 12,
            cfg_hidpi: 1,
            cfg_max_pixel_edge: 2048,
            cfg_adaptive_quality: true,
            cfg_auto_max_in_flight: true,
            cfg_max_in_flight: 4,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "usb".into(),
                native_width: 2048,
                native_height: 1536,
                logical_width: 1024,
                logical_height: 768,
                coded_width: 2048,
                coded_height: 1536,
                hidpi: 1,
                frames_sent: 200,
                dropped_frames: 0,
                actual_fps: 28.0,
                actual_bitrate_kbps: 6000,
                in_flight: 2,
                max_in_flight: 4,
                auto_max_in_flight: true,
                abr_tier: 0,
                rtt_ms: Some(120),
            }],
            ..Default::default()
        };
        let r_2048 = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_2048_aligned, &[], &[]);
        assert!(
            !r_2048
                .recommended_tuning
                .iter()
                .any(|r| r.settings_patch.get("max_pixel_edge").is_some()),
            "must not recommend shrinking 2048px -> 1920px when already 1:1 aligned and RTT < 180ms"
        );
        let rt_static_desktop = RuntimeDiagnosticInput {
            cfg_fps: 60,
            cfg_max_pixel_edge: 2048,
            cfg_auto_max_in_flight: true,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "wifi".into(),
                native_width: 2048,
                native_height: 1536,
                logical_width: 1024,
                logical_height: 768,
                coded_width: 2048,
                coded_height: 1536,
                hidpi: 2,
                frames_sent: 100,
                dropped_frames: 0,
                actual_fps: 10.0,
                actual_bitrate_kbps: 2000,
                in_flight: 3,
                max_in_flight: 4,
                auto_max_in_flight: true,
                abr_tier: 0,
                rtt_ms: Some(25),
            }],
            ..rt_2048_aligned
        };
        let r_static = analyze_at(now, DiagnosticSymptom::Auto, &rt_static_desktop, &[], &[]);
        assert!(
            !r_static
                .recommended_tuning
                .iter()
                .any(|r| r.category == "client_decode_slow"),
            "static low-RTT desktop with zero drops must not trigger client_decode_slow"
        );

        // Case 3: Wi-Fi network congestion (ABR T2 + 15% drop ratio + ABR disabled)
        let rt_net = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            active_ipad_sessions: 1,
            max_abr_tier: 2,
            total_dropped_frames: 45,
            cfg_fps: 60,
            cfg_bitrate_mbps: 20,
            cfg_hidpi: 1,
            cfg_max_pixel_edge: 0,
            cfg_adaptive_quality: false,
            cfg_auto_max_in_flight: false,
            cfg_max_in_flight: 6,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "wifi".into(),
                native_width: 2360,
                native_height: 1640,
                logical_width: 1180,
                logical_height: 820,
                coded_width: 1180,
                coded_height: 820,
                hidpi: 1,
                frames_sent: 255,
                dropped_frames: 45,
                actual_fps: 36.0,
                actual_bitrate_kbps: 9500,
                in_flight: 5,
                max_in_flight: 6,
                auto_max_in_flight: false,
                abr_tier: 2,
                rtt_ms: Some(145),
            }],
            ..Default::default()
        };
        let r_net = analyze_at(now, DiagnosticSymptom::LagStutter, &rt_net, &[], &[]);
        let net_rec = r_net
            .recommended_tuning
            .iter()
            .find(|r| r.category == "network_congestion")
            .expect("must compute concrete Wi-Fi tuning values");
        let rec_br = net_rec.settings_patch["bitrate_mbps"].as_u64().unwrap();
        assert!((4..=8).contains(&rec_br), "expected safe bitrate 4..=8 Mbps, got {rec_br}");
        assert_eq!(net_rec.settings_patch["fps"], 30);
        assert_eq!(net_rec.settings_patch["adaptive_quality"], true);
        assert_eq!(net_rec.settings_patch["auto_max_in_flight"], true);

        // Case 4: Browser OOM tab_crash triggers concrete web viewer downgrade patch
        let rt_web = RuntimeDiagnosticInput {
            version: "0.5.6".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            cfg_web_fps: 60,
            cfg_web_bitrate_mbps: 16,
            cfg_web_hidpi: 2,
            cfg_web_max_pixel_edge: 0,
            ..Default::default()
        };
        let ce = vec![ClientDiagnosticEvent {
            ts_ms: (now - 5) * 1000,
            kind: "tab_crash".into(),
            summary: "标签页崩溃重载".into(),
            detail: "age=12s".into(),
        }];
        let r_web = analyze_at_with_client_events(now, DiagnosticSymptom::LagStutter, &rt_web, &[], &[], &ce);
        let web_rec = r_web
            .recommended_tuning
            .iter()
            .find(|r| r.category == "browser_decode_pressure")
            .expect("tab_crash must recommend concrete web viewer settings");
        assert_eq!(web_rec.settings_patch["web_bitrate_mbps"], 6);
        assert_eq!(web_rec.settings_patch["web_fps"], 24);
        assert_eq!(web_rec.settings_patch["web_hidpi"], 1);
        assert_eq!(web_rec.settings_patch["web_max_pixel_edge"], 1600);
        assert!(r_web.feedback_markdown.contains("自检定量调优建议"));
        // Verify 1-click fixed-point idempotency after applying browser_decode_pressure patch
        let rt_web_applied = RuntimeDiagnosticInput {
            cfg_web_fps: 24,
            cfg_web_bitrate_mbps: 6,
            cfg_web_hidpi: 1,
            cfg_web_max_pixel_edge: 1600,
            ..rt_web
        };
        let r_web2 = analyze_at_with_client_events(now, DiagnosticSymptom::LagStutter, &rt_web_applied, &[], &[], &ce);
        assert!(
            !r_web2.recommended_tuning.iter().any(|r| r.category == "browser_decode_pressure"),
            "browser_decode_pressure must converge in 1 click after applying its patch"
        );
    }

    #[test]
    fn all_node_source_files_and_unique_topo_ranks_exist() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut ranks = HashSet::new();
        for n in GRAPH_NODES {
            assert!(
                ranks.insert(n.topo_rank),
                "duplicate topo_rank {} on node {}",
                n.topo_rank,
                n.id
            );
            assert!(
                (n.topo_rank as usize) < GRAPH_NODES.len(),
                "topo_rank {} out of bounds for node {}",
                n.topo_rank,
                n.id
            );
            for rel in n.source_files {
                let p = root.join(rel);
                assert!(
                    p.exists(),
                    "DRIFT GUARD FAILED: node {} references non-existent source file `{}`",
                    n.id,
                    rel
                );
            }
        }
        assert_eq!(ranks.len(), GRAPH_NODES.len());
    }

    #[test]
    fn critical_browser_faults_bidirectional_parity_with_frontend() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = [
            "src/web/viewer.html",
            "web-ui/src/utils/clientDiagnostics.ts",
            "web-ui/src/api.ts",
            "web-ui/src/utils/directPip.ts",
        ];
        let mut emitted = HashSet::new();
        for rel in files {
            let content = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            for marker in ["reportViewerFault('", "recordClientFault('"] {
                let mut rest = content.as_str();
                while let Some(idx) = rest.find(marker) {
                    let after = &rest[idx + marker.len()..];
                    if let Some(end) = after.find('\'') {
                        emitted.insert(after[..end].to_string());
                        rest = &after[end + 1..];
                    } else {
                        break;
                    }
                }
            }
        }
        let backend: HashSet<String> = CRITICAL_BROWSER_FAULTS.iter().map(|s| (*s).to_string()).collect();
        for f in &backend {
            assert!(
                emitted.contains(f),
                "DRIFT GUARD FAILED: backend CRITICAL_BROWSER_FAULTS entry `{f}` is never emitted by frontend"
            );
        }
        for f in &emitted {
            assert!(
                backend.contains(f),
                "DRIFT GUARD FAILED: frontend emits `{f}` which is missing from CRITICAL_BROWSER_FAULTS"
            );
        }
    }

    #[test]
    fn tla_diagnostics_spec_matches_rust_graph_topology() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tla = std::fs::read_to_string(root.join("docs/tla/DiagnosticsCausalGraph.tla"))
            .expect("docs/tla/DiagnosticsCausalGraph.tla must exist");

        // 1) Verify every node id & exact topo_rank matches TLA+ Nodes & TopoRank.
        let mut tla_edge_count = 0usize;
        for line in tla.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("<<\"") && trimmed.contains("\", \"") {
                tla_edge_count += 1;
            }
        }
        assert_eq!(
            tla_edge_count,
            GRAPH_EDGES.len(),
            "TLA+ Edges cardinality ({tla_edge_count}) diverged from GRAPH_EDGES ({})",
            GRAPH_EDGES.len()
        );
        for n in GRAPH_NODES {
            let node_lit = format!("\"{}\"", n.id);
            assert!(
                tla.contains(&node_lit),
                "TLA+ DiagnosticsCausalGraph.tla missing node `{}`",
                n.id
            );
            let rank_pattern = format!("|-> {}", n.topo_rank);
            let has_rank_line = tla.lines().any(|l| {
                let t = l.trim();
                t.starts_with(n.id) && t.contains(&rank_pattern)
            });
            assert!(
                has_rank_line,
                "TLA+ DiagnosticsCausalGraph.tla TopoRank mismatch for `{}` (expected {})",
                n.id,
                n.topo_rank
            );
        }
        for e in GRAPH_EDGES {
            let edge_lit = format!("<<\"{}\", \"{}\">>", e.from, e.to);
            assert!(
                tla.contains(&edge_lit),
                "TLA+ DiagnosticsCausalGraph.tla missing edge {edge_lit}"
            );
        }
    }

    #[test]
    fn same_layer_cycle_and_exhaustive_attribution_invariants() {
        // 1) Explicit regression test for the same-layer mutual cycle `web_stream <-> p2p_relay`
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "arm64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            p2p_enabled: true,
            p2p_total_viewers: 2,
            p2p_fallback_viewers: 1,
            ..Default::default()
        };
        let warn_logs = vec![LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3202".into()),
            message: "[IDIS-3202] Viewer WS timeout: no Pong received for >45s".into(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::LagStutter, &rt, &warn_logs, &[]);
        assert_eq!(report.overall_status, Severity::Warn);
        assert_eq!(
            report.root_cause_ids,
            vec!["web_stream".to_string()],
            "equal-severity web_stream<->p2p_relay cycle must elect web_stream as root cause, never empty!"
        );
        assert_eq!(report.downstream_ids, vec!["p2p_relay".to_string()]);
        assert!(
            report.summary.contains("定位到 1 处疑似根因"),
            "summary must reflect located fault: {}",
            report.summary
        );

        // 2) Exhaustive invariant check over ALL 2^13 = 8,192 (Ok/Warn) subsets of all 13 nodes
        let rank_lookup: HashMap<&'static str, u8> =
            GRAPH_NODES.iter().map(|n| (n.id, n.topo_rank)).collect();
        for mask in 1u32..(1u32 << GRAPH_NODES.len()) {
            let mut status = HashMap::with_capacity(GRAPH_NODES.len());
            for (i, n) in GRAPH_NODES.iter().enumerate() {
                let s = if (mask & (1 << i)) != 0 { Severity::Warn } else { Severity::Ok };
                status.insert(n.id, s);
            }
            let caused_by = compute_causal_attribution(&status);
            let roots: Vec<&str> = GRAPH_NODES
                .iter()
                .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
                .map(|n| n.id)
                .collect();
            assert!(!roots.is_empty(), "mask={mask:#x} had abnormal nodes but empty root_cause_ids!");
            // Verify strict dominance asymmetry
            for (to, froms) in &caused_by {
                for from in froms {
                    assert!(
                        !caused_by.get(from).is_some_and(|v| v.contains(to)),
                        "mutual dominance cycle between {from} and {to} at mask={mask:#x}"
                    );
                }
            }
        }

        // 3) Exhaustive mixed-severity (Ok/Warn/Error = 3^6 = 729) over the entire cyclic core
        let cyclic_core = [
            "virtual_display",
            "capture_macos",
            "usb_transport",
            "wifi_transport",
            "web_stream",
            "p2p_relay",
        ];
        let sevs = [Severity::Ok, Severity::Warn, Severity::Error];
        for mut code in 1usize..729usize {
            let mut status: HashMap<&'static str, Severity> =
                GRAPH_NODES.iter().map(|n| (n.id, Severity::Ok)).collect();
            for node in cyclic_core {
                status.insert(node, sevs[code % 3]);
                code /= 3;
            }
            let caused_by = compute_causal_attribution(&status);
            let roots: Vec<&str> = GRAPH_NODES
                .iter()
                .filter(|n| status[n.id] >= Severity::Warn && !caused_by.contains_key(n.id))
                .map(|n| n.id)
                .collect();
            assert!(!roots.is_empty(), "mixed-severity cyclic core produced empty root causes!");
            for (to, froms) in &caused_by {
                for from in froms {
                    assert!(edge_dominates(status[from], rank_lookup[from], status[to], rank_lookup[to]));
                    assert!(!edge_dominates(status[to], rank_lookup[to], status[from], rank_lookup[from]));
                }
            }
        }
    }

    #[test]
    fn offscreen_window_log_triggers_capture_macos_root_cause() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            ..Default::default()
        };
        let logs = vec![LogEntry {
            ts: now - 5,
            level: "WARN".to_string(),
            target: "idis::events".to_string(),
            event_id: Some("IDIS-2201".into()),
            message: "[IDIS-2201] [web-screen:window:42] Target window is off-screen or minimized (on_screen=false) — macOS ScreenCaptureKit cannot deliver frames until restored".to_string(),
        }];
        let report = analyze_at(now, DiagnosticSymptom::Auto, &rt, &logs, &[]);
        assert_eq!(report.overall_status, Severity::Warn);
        assert!(
            report.root_cause_ids.contains(&"capture_macos".to_string()),
            "expected capture_macos root cause, got: {:?}",
            report.root_cause_ids
        );
    }

    #[test]
    fn gray_failure_probes_surface_in_self_check() {
        let now = 1_700_000_500u64;
        let rt = RuntimeDiagnosticInput {
            version: "0.5.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            ..Default::default()
        };
        // 1) Universal backend 3s zero-frame WARN -> web_stream root cause
        let zero_logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3205".into()),
            message: "[IDIS-3205] [web-stream] WebSocket viewer #7 received zero video frames after 3s (target=standalone)".into(),
        }];
        let r1 = analyze_at(now, DiagnosticSymptom::Auto, &rt, &zero_logs, &[]);
        assert_eq!(r1.overall_status, Severity::Warn);
        assert!(
            r1.root_cause_ids.contains(&"web_stream".to_string()),
            "expected web_stream root cause for 3s zero-frame WARN, got: {:?}",
            r1.root_cause_ids
        );

        // 2) Frontend gray-failure probes (pip_black_frame, pip_close_failed, mse_stall) -> browser_player root cause
        for kind in ["pip_black_frame", "pip_close_failed", "mse_stall"] {
            let ce = vec![ClientDiagnosticEvent {
                ts_ms: (now - 1) * 1000,
                kind: kind.into(),
                summary: format!("probe {kind}"),
                detail: "synthetic".into(),
            }];
            let r = analyze_at_with_client_events(now, DiagnosticSymptom::Auto, &rt, &[], &[], &ce);
            assert_eq!(r.overall_status, Severity::Warn, "kind={kind} must elevate status to Warn");
            assert!(
                r.root_cause_ids.contains(&"browser_player".to_string()),
                "kind={kind} must surface browser_player root cause, got: {:?}",
                r.root_cause_ids
            );
        }

        // 3) TLS/Tailscale cert init failure log -> web_stream root cause
        let tls_logs = vec![LogEntry {
            ts: now - 3,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3206".into()),
            message: "[IDIS-3206] TLS initialization failed (falling back to plain HTTP): tailscale cert failed".into(),
        }];
        let r_tls = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &tls_logs, &[]);
        assert_eq!(r_tls.overall_status, Severity::Warn);
        assert!(
            r_tls.root_cause_ids.contains(&"web_stream".to_string()),
            "TLS init failure must surface web_stream root cause, got: {:?}",
            r_tls.root_cause_ids
        );

        // 4) Auth brute-force 429 rate-limit log (IDIS-1205) -> auth_lock Error root cause
        let bf_logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-1205".into()),
            message: "[IDIS-1205] [web <redacted> -> <redacted>] Rate-limited brute-force authentication attempt (scope=admin, entry=login)".into(),
        }];
        let r_bf = analyze_at(now, DiagnosticSymptom::Auto, &rt, &bf_logs, &[]);
        assert_eq!(r_bf.overall_status, Severity::Error);
        assert!(
            r_bf.root_cause_ids.contains(&"auth_lock".to_string()),
            "IDIS-1205 brute-force 429 must surface auth_lock root cause, got: {:?}",
            r_bf.root_cause_ids
        );

        // 5) Wi-Fi / USB video send deadline failure logs (IDIS-3107 / IDIS-3004)
        let wifi_send_logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3107".into()),
            message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 137513 frames: write_vectored frame deadline exceeded (5001ms)".into(),
        }];
        let r_wsend = analyze_at(now, DiagnosticSymptom::Auto, &rt, &wifi_send_logs, &[]);
        assert_eq!(r_wsend.overall_status, Severity::Warn);
        assert!(
            r_wsend.root_cause_ids.contains(&"wifi_transport".to_string()),
            "IDIS-3107 video send failure must surface wifi_transport root cause, got: {:?}",
            r_wsend.root_cause_ids
        );

        let usb_send_logs = vec![LogEntry {
            ts: now - 2,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3004".into()),
            message: "[IDIS-3004] [<redacted>] USB video send failed after 500 frames: broken pipe".into(),
        }];
        let r_usend = analyze_at(now, DiagnosticSymptom::CannotConnect, &rt, &usb_send_logs, &[]);
        assert_eq!(r_usend.overall_status, Severity::Warn);
        assert!(
            r_usend.root_cause_ids.contains(&"usb_transport".to_string()),
            "IDIS-3004 video send failure must surface usb_transport root cause, got: {:?}",
            r_usend.root_cause_ids
        );
    }

    #[test]
    fn long_session_low_drop_ratio_does_not_false_positive_or_downgrade_bitrate() {
        let now = 1_796_958_217u64;
        // 1) Long-running 66-minute session: 53,931 frames sent, 148 cumulative drops (0.27%),
        //    ABR back at T0, steady Wi-Fi RTT 72ms -> must be healthy with zero bitrate downgrade.
        let rt_long = RuntimeDiagnosticInput {
            version: "0.6.1".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            active_ipad_sessions: 1,
            max_abr_tier: 0,
            total_dropped_frames: 148,
            cfg_fps: 30,
            cfg_bitrate_mbps: 10,
            cfg_hidpi: 2,
            cfg_adaptive_quality: true,
            cfg_auto_max_in_flight: true,
            cfg_max_in_flight: 4,
            ipad_sessions: vec![SessionTelemetryInput {
                transport: "wifi".into(),
                native_width: 2048,
                native_height: 1536,
                logical_width: 1024,
                logical_height: 768,
                coded_width: 2048,
                coded_height: 1536,
                hidpi: 2,
                frames_sent: 53_931,
                dropped_frames: 148,
                actual_fps: 15.0,
                actual_bitrate_kbps: 200,
                in_flight: 1,
                max_in_flight: 3,
                auto_max_in_flight: true,
                abr_tier: 0,
                rtt_ms: Some(72),
            }],
            ..Default::default()
        };
        let r_long = analyze_at(now, DiagnosticSymptom::Auto, &rt_long, &[], &[]);
        assert_eq!(
            r_long.overall_status,
            Severity::Ok,
            "0.27% lifetime drop ratio at ABR T0 must not false-warn: {:?}",
            r_long.root_cause_ids
        );
        assert!(
            !r_long.root_cause_ids.contains(&"wifi_transport".to_string()),
            "wifi_transport must not be flagged for 0.27% lifetime drops"
        );
        assert!(
            !r_long
                .recommended_tuning
                .iter()
                .any(|r| r.category == "network_congestion"),
            "must not repeatedly recommend bitrate downgrade on healthy long-running session: {:?}",
            r_long.recommended_tuning
        );

        // 2) Genuine high drop ratio (45 drops / 195 total = 23.1%) while ABR is still T0:
        //    must flag wifi_transport AND distinguish ABR T0 vs congestion tier T2 cleanly.
        let rt_drop = RuntimeDiagnosticInput {
            total_dropped_frames: 45,
            ipad_sessions: vec![SessionTelemetryInput {
                frames_sent: 150,
                dropped_frames: 45,
                ..rt_long.ipad_sessions[0].clone()
            }],
            ..rt_long.clone()
        };
        let r_drop = analyze_at(now, DiagnosticSymptom::Auto, &rt_drop, &[], &[]);
        assert_eq!(r_drop.overall_status, Severity::Warn);
        assert!(r_drop.root_cause_ids.contains(&"wifi_transport".to_string()));
        let rec = r_drop
            .recommended_tuning
            .iter()
            .find(|r| r.category == "network_congestion")
            .expect("23% drop ratio must trigger network_congestion recommendation");
        assert!(
            rec.summary.contains("ABR 档位 T0 · 拥塞等级 T2"),
            "summary must not mislabel congestion tier as ABR tier: {}",
            rec.summary
        );

        // 3) Zero-delivered stalled stream fallback (>= 30 drops, 0 frames sent) still warns.
        let rt_stalled = RuntimeDiagnosticInput {
            total_dropped_frames: 40,
            ipad_sessions: vec![SessionTelemetryInput {
                frames_sent: 0,
                dropped_frames: 40,
                ..rt_long.ipad_sessions[0].clone()
            }],
            ..rt_long
        };
        let r_stalled = analyze_at(now, DiagnosticSymptom::Auto, &rt_stalled, &[], &[]);
        assert_eq!(r_stalled.overall_status, Severity::Warn);
        assert!(r_stalled.root_cause_ids.contains(&"wifi_transport".to_string()));
    }

    #[test]
    fn wifi_send_timeout_diagnostics_detects_disconnect_and_converges_in_one_click() {
        let now = 1_700_005_000u64;
        let base_rt = RuntimeDiagnosticInput {
            version: "0.6.4".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            screen_recording_required: true,
            screen_recording_granted: true,
            accessibility_required: true,
            accessibility_granted: true,
            wifi_enabled: true,
            cfg_wifi_send_timeout_secs: 8,
            ..Default::default()
        };

        // 1) Recent IDIS-3107 write timeout at SO_SNDTIMEO=8s -> recommends 12s, converges in 1 click
        let recent_logs = vec![LogEntry {
            ts: now - 10,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3107".into()),
            message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 65321 frames: write timeout (SO_SNDTIMEO=8s, elapsed=8003ms): Resource temporarily unavailable (os error 35)".into(),
        }];
        let r1 = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &recent_logs, &[]);
        assert_eq!(r1.overall_status, Severity::Warn);
        assert!(r1.root_cause_ids.contains(&"wifi_transport".to_string()));
        let rec1 = r1
            .recommended_tuning
            .iter()
            .find(|r| r.category == "wifi_send_timeout")
            .expect("IDIS-3107 write timeout must emit wifi_send_timeout tuning recommendation");
        assert_eq!(rec1.settings_patch["wifi_send_timeout_secs"], 12);

        // Apply 1-click patch (8s -> 12s) and re-analyze -> must converge cleanly!
        let rt_applied = RuntimeDiagnosticInput {
            cfg_wifi_send_timeout_secs: 12,
            ..base_rt.clone()
        };
        let r1_after = analyze_at(now, DiagnosticSymptom::Auto, &rt_applied, &recent_logs, &[]);
        assert!(
            !r1_after
                .recommended_tuning
                .iter()
                .any(|r| r.category == "wifi_send_timeout"),
            "wifi_send_timeout recommendation must converge in 1 click after applying 12s, got {:?}",
            r1_after.recommended_tuning
        );

        // 2) Historical (>15m ago) legacy v0.6.3 `os error 35` IDIS-3107 log while still at 8s
        //    must STILL surface actionable Warn + tuning recommendation, and converge once raised to 12s.
        let legacy_hist_logs = vec![LogEntry {
            ts: now - 2400, // 40 minutes ago
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3107".into()),
            message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 65321 frames: Resource temporarily unavailable (os error 35)".into(),
        }];
        let r_hist = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &legacy_hist_logs, &[]);
        assert_eq!(r_hist.overall_status, Severity::Warn);
        assert!(r_hist.root_cause_ids.contains(&"wifi_transport".to_string()));
        let rec_hist = r_hist
            .recommended_tuning
            .iter()
            .find(|r| r.category == "wifi_send_timeout")
            .expect("historical legacy EAGAIN disconnect must still suggest raising wifi_send_timeout_secs");
        assert_eq!(rec_hist.settings_patch["wifi_send_timeout_secs"], 12);

        let r_hist_after = analyze_at(now, DiagnosticSymptom::Auto, &rt_applied, &legacy_hist_logs, &[]);
        assert!(
            !r_hist_after
                .recommended_tuning
                .iter()
                .any(|r| r.category == "wifi_send_timeout"),
            "historical legacy disconnect must clear once timeout raised to 12s"
        );

        // 3) Non-timeout peer reset (Broken pipe / Connection reset) must NOT suggest raising timeout
        let reset_logs = vec![LogEntry {
            ts: now - 5,
            level: "WARN".into(),
            target: "idis::events".into(),
            event_id: Some("IDIS-3107".into()),
            message: "[IDIS-3107] [<redacted>] Wi-Fi video send failed after 100 frames: Broken pipe (os error 32)".into(),
        }];
        let r_reset = analyze_at(now, DiagnosticSymptom::Auto, &base_rt, &reset_logs, &[]);
        assert!(
            !r_reset
                .recommended_tuning
                .iter()
                .any(|r| r.category == "wifi_send_timeout"),
            "Broken pipe must not false-recommend raising wifi_send_timeout_secs"
        );
    }
}
