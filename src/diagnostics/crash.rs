use super::{scrub_text, truncate_chars, CRASH_RECENT_WINDOW_SECS};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

pub(super) fn read_crash_dismissed_ts(crash_log_path: &Path) -> u64 {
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

/// Scan multiple macOS `DiagnosticReports` directories (e.g. `~/Library/Logs/DiagnosticReports`
/// and `/Library/Logs/DiagnosticReports`) and pick the newest valid recent `idis-*.ips` /
/// `idis_*.ips` crash report across all of them.
pub fn scan_macos_ips_reports_in_dirs<P: AsRef<Path>>(
    dirs: &[P],
    now_secs: u64,
    dismissed_ts: u64,
) -> Option<CrashRecord> {
    dirs.iter()
        .filter_map(|dir| scan_macos_ips_reports_in(dir.as_ref(), now_secs, dismissed_ts))
        .max_by_key(|rec| rec.ts)
}

/// Load the newest recent crash record across `~/.config/idis-last-crash.log` (Rust panic) and,
/// on macOS (outside mock mode), `~/Library/Logs/DiagnosticReports` and
/// `/Library/Logs/DiagnosticReports` (`idis-*.ips` / `idis_*.ips` native C/ObjC crashes).
pub fn load_latest_crash_record(config_path: Option<&Path>, include_macos_ips: bool) -> Option<CrashRecord> {
    let crash_path = crash_log_path_for(config_path)?;
    let panic_rec = read_last_crash_record(&crash_path);

    let ips_rec = if include_macos_ips && cfg!(target_os = "macos") {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let dismissed_ts = read_crash_dismissed_ts(&crash_path);
        let mut dirs: Vec<PathBuf> = Vec::with_capacity(2);
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Library").join("Logs").join("DiagnosticReports"));
        }
        dirs.push(PathBuf::from("/Library/Logs/DiagnosticReports"));
        scan_macos_ips_reports_in_dirs(&dirs, now, dismissed_ts)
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

