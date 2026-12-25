use crate::config::CaptureRect;
use crate::platform::ffmpeg_capture::{
    build_windows_ddagrab_input_args, build_windows_gdigrab_input_args, compute_letterbox_viewport,
    parse_ddagrab_probed_dimensions, ContentViewport, FfmpegPipelineSpec, FfmpegProcess,
};
use crate::platform::mdns::publish_mdns;
use crate::platform::touch_cursor::{
    TouchCursorAnchor, TouchRestorePoint, TOUCH_RESTORE_DELAY_MS,
};
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, evaluate_windows_firewall_rules_for_exe,
    latest_frame_channel, BonjourHandle, CaptureHandle, CaptureParams, CursorState, DisplayBackend,
    FrameReceiver, FrameSender, HostSystemInfo, WindowsFirewallInboundStatus,
};
use crate::protocol::messages::{
    InputEvent, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_META, KEY_MOD_SHIFT,
};
use crate::platform::windows_service;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{
    BOOL, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, LPARAM, POINT, RECT,
};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, VK_BACK, VK_CONTROL, VK_DELETE,
    VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6,
    VK_F7, VK_F8, VK_F9, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN,
    VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SetProcessDPIAware, MONITORINFOF_PRIMARY, SM_CXSCREEN,
    SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Native Windows backend:
/// - Per-Monitor DPI Awareness v2 for accurate physical-pixel capture and cursor geometry
/// - Pure-Rust `mdns-sd` Bonjour advertisement
/// - `ffmpeg` DXGI Desktop Duplication (`ddagrab`) with automatic `gdigrab` fallback
///   (supports `libx264`, `h264_nvenc`, `h264_qsv`, `h264_amf`) and true pause/resume
/// - Direct Win32 `SendInput`, `GetCursorPos`, and `EnumDisplayMonitors`
pub struct WindowsBackend;

/// Enable Per-Monitor DPI Awareness v2 early on startup so `EnumDisplayMonitors`, `GetSystemMetrics`,
/// and `GetCursorPos` all operate in consistent physical pixel coordinates on 125%/150%/200% DPI-scaled displays.
pub fn init_process_dpi_awareness() {
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            let _ = SetProcessDPIAware();
        }
    }
}

/// Native zero-subprocess Windows lock-screen detection via `ProcessIdToSessionId` +
/// `OpenInputDesktop` + `GetUserObjectInformationW(UOI_NAME)`.
/// - In Session 0 (non-interactive SSH/service), returns `false` (handled separately as a
///   Session-0 permission warning instead of a fake lock state).
/// - In Session >= 1 (both user mode and `LocalSystem` service worker mode), returns `true`
///   whenever the active desktop is `Winlogon` / `Screen-saver` / UAC or inaccessible.
pub fn is_screen_locked() -> bool {
    windows_service::is_console_desktop_locked()
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);
    let mut val_type: u32 = 0;
    let mut data: u32 = 0;
    let mut data_len: u32 = size_of::<u32>() as u32;
    let query_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        )
    };
    if query_rc == ERROR_SUCCESS && val_type == REG_DWORD && data_len as usize == size_of::<u32>() {
        Some(data)
    } else {
        None
    }
}

fn query_windows_firewall_enabled() -> Option<bool> {
    const PROFILES: &[&str] = &[
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    ];
    let mut any_readable = false;
    for subkey in PROFILES {
        if let Some(enabled) = read_hklm_dword(subkey, "EnableFirewall") {
            any_readable = true;
            if enabled != 0 {
                return Some(true);
            }
        }
    }
    any_readable.then_some(false)
}

enum RegEnumStep {
    Value(String),
    Skip,
    Done,
}

fn decode_reg_sz_bytes(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn enum_reg_sz_at(
    hkey: HKEY,
    index: u32,
    name_buf: &mut Vec<u16>,
    data_buf: &mut Vec<u8>,
) -> RegEnumStep {
    for _ in 0..2 {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type: u32 = 0;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc == ERROR_MORE_DATA {
            let need_data = (data_len as usize).saturating_add(2);
            if need_data > data_buf.len() && need_data <= 65_536 {
                data_buf.resize(need_data, 0);
            } else if name_buf.len() < 16_384 {
                name_buf.resize(name_buf.len() * 2, 0);
            } else {
                return RegEnumStep::Skip;
            }
            continue;
        }
        if rc == ERROR_NO_MORE_ITEMS {
            return RegEnumStep::Done;
        }
        if rc != ERROR_SUCCESS || val_type != REG_SZ {
            return RegEnumStep::Skip;
        }
        let used = (data_len as usize).min(data_buf.len());
        return RegEnumStep::Value(decode_reg_sz_bytes(&data_buf[..used]));
    }
    RegEnumStep::Skip
}

fn read_windows_firewall_rule_strings() -> Option<Vec<String>> {
    const RULES_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let subkey_w = to_wide_null(RULES_SUBKEY);
    let mut hkey: HKEY = std::ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];
    let mut rules = Vec::new();
    for index in 0..65_536u32 {
        match enum_reg_sz_at(hkey, index, &mut name_buf, &mut data_buf) {
            RegEnumStep::Value(s) => rules.push(s),
            RegEnumStep::Skip => {}
            RegEnumStep::Done => break,
        }
    }
    Some(rules)
}

static FIREWALL_PROBE_CACHE: Mutex<Option<(Instant, WindowsFirewallInboundStatus)>> =
    Mutex::new(None);
const FIREWALL_PROBE_CACHE_TTL: Duration = Duration::from_secs(30);

fn probe_windows_firewall_inbound_live() -> WindowsFirewallInboundStatus {
    let Some(firewall_enabled) = query_windows_firewall_enabled() else {
        return WindowsFirewallInboundStatus::NotApplicable;
    };
    if !firewall_enabled {
        return WindowsFirewallInboundStatus::Allowed;
    }
    let Ok(exe_path) = std::env::current_exe() else {
        return WindowsFirewallInboundStatus::NotApplicable;
    };
    let Some(exe_str) = exe_path.to_str() else {
        return WindowsFirewallInboundStatus::NotApplicable;
    };
    let Some(rules) = read_windows_firewall_rule_strings() else {
        return WindowsFirewallInboundStatus::NotApplicable;
    };
    let rule_refs: Vec<&str> = rules.iter().map(String::as_str).collect();
    evaluate_windows_firewall_rules_for_exe(firewall_enabled, &rule_refs, exe_str)
}

/// Zero-subprocess, locale-independent Windows Defender Firewall inbound rule probe (cached 30s).
pub fn query_windows_firewall_inbound_status() -> WindowsFirewallInboundStatus {
    if let Ok(guard) = FIREWALL_PROBE_CACHE.lock() {
        if let Some((ts, status)) = *guard {
            if ts.elapsed() < FIREWALL_PROBE_CACHE_TTL {
                return status;
            }
        }
    }
    let status = probe_windows_firewall_inbound_live();
    if let Ok(mut guard) = FIREWALL_PROBE_CACHE.lock() {
        *guard = Some((Instant::now(), status));
    }
    status
}

impl WindowsBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct WinMonitorInfo {
    display_id: u32,
    #[allow(dead_code)]
    hmon: HMONITOR,
    rect: CaptureRect,
    #[allow(dead_code)]
    work_rect: RECT,
    is_primary: bool,
    device_name: String,
    name: String,
}

unsafe extern "system" fn enum_monitor_cb(
    hmon: HMONITOR,
    _hdc: HDC,
    rect_ptr: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    if lparam == 0 {
        return 1;
    }
    let list = &mut *(lparam as *mut Vec<WinMonitorInfo>);
    let mut mi: MONITORINFOEXW = zeroed();
    mi.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    let (r, work_rect, is_primary, device_name) =
        if GetMonitorInfoW(hmon, &mut mi.monitorInfo as *mut MONITORINFO) != 0 {
            let nul = mi
                .szDevice
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(mi.szDevice.len());
            let raw_dev = String::from_utf16_lossy(&mi.szDevice[..nul]);
            let clean_dev = raw_dev.strip_prefix(r"\\.\").unwrap_or(&raw_dev).to_string();
            (
                mi.monitorInfo.rcMonitor,
                mi.monitorInfo.rcWork,
                (mi.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
                clean_dev,
            )
        } else if !rect_ptr.is_null() {
            let r = *rect_ptr;
            (r, r, r.left == 0 && r.top == 0, String::new())
        } else {
            return 1;
        };

    let w = (r.right - r.left).max(320) as u32 & !1;
    let h = (r.bottom - r.top).max(240) as u32 & !1;
    list.push(WinMonitorInfo {
        display_id: 0,
        hmon,
        rect: CaptureRect {
            x: r.left,
            y: r.top,
            width: w,
            height: h,
        },
        work_rect,
        is_primary,
        device_name,
        name: String::new(),
    });
    1
}

/// Enumerate active monitors sorted deterministically with the primary display first (`display_id = 1`,
/// matching DXGI `output_idx = 0`), followed by secondary displays (`display_id = 2, 3, ...`).
fn enumerate_monitors() -> Vec<WinMonitorInfo> {
    let mut monitors: Vec<WinMonitorInfo> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(enum_monitor_cb),
            (&mut monitors as *mut Vec<WinMonitorInfo>) as LPARAM,
        );
    }
    if monitors.is_empty() {
        let w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(320) as u32 & !1;
        let h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(240) as u32 & !1;
        monitors.push(WinMonitorInfo {
            display_id: 1,
            hmon: std::ptr::null_mut(),
            rect: CaptureRect {
                x: 0,
                y: 0,
                width: w,
                height: h,
            },
            work_rect: RECT {
                left: 0,
                top: 0,
                right: w as i32,
                bottom: h as i32,
            },
            is_primary: true,
            device_name: "DISPLAY1".to_string(),
            name: "电脑主屏幕".to_string(),
        });
        return monitors;
    }

    monitors.sort_by(|a, b| {
        b.is_primary
            .cmp(&a.is_primary)
            .then_with(|| a.rect.x.cmp(&b.rect.x))
            .then_with(|| a.rect.y.cmp(&b.rect.y))
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    for (idx, m) in monitors.iter_mut().enumerate() {
        m.display_id = (idx + 1) as u32;
        m.name = if m.is_primary {
            "电脑主屏幕".to_string()
        } else if m.device_name.is_empty() {
            format!("显示器 {}", idx + 1)
        } else {
            format!("显示器 {} ({})", idx + 1, m.device_name)
        };
    }
    monitors
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsCaptureSource {
    Ddagrab { output_idx: u32 },
    Gdigrab,
}

/// Probe a single FFmpeg hardware H.264 encoder with a fast 1-frame synthetic test.
fn probe_windows_hw_encoder(ffmpeg_path: &str, encoder: &str) -> bool {
    let mut cmd = Command::new(ffmpeg_path);
    crate::proxy::strip_proxy_env_on_command(&mut cmd);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-f",
        "lavfi",
        "-i",
        "color=c=black:s=256x256:r=30",
        "-frames:v",
        "1",
        "-vf",
        "format=nv12",
        "-c:v",
        encoder,
        "-profile:v",
        "main",
        "-bf",
        "0",
        "-f",
        "null",
        "-",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(2000);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Resolve the Windows FFmpeg H.264 encoder: when `requested` is `"auto"` (or empty), probes
/// GPU hardware encoders (`h264_nvenc` -> `h264_qsv` -> `h264_amf`) once per `ffmpeg_path`
/// and caches the result, falling back cleanly to `libx264`.
fn resolve_windows_encoder(ffmpeg_path: &str, requested: &str) -> String {
    let req = requested.trim();
    if !req.is_empty() && !req.eq_ignore_ascii_case("auto") {
        return req.to_string();
    }
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(enc) = map.get(ffmpeg_path) {
            return enc.clone();
        }
    }
    let chosen = ["h264_nvenc", "h264_qsv", "h264_amf"]
        .into_iter()
        .find(|enc| probe_windows_hw_encoder(ffmpeg_path, enc))
        .unwrap_or("libx264")
        .to_string();
    info!("Windows FFmpeg encoder auto-selected: {chosen}");
    if let Ok(mut map) = cache.lock() {
        map.insert(ffmpeg_path.to_string(), chosen.clone());
    }
    chosen
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DdagrabProbeFailure {
    PermissionDenied,
    NoActiveDisplay,
    Transient,
}

fn classify_ddagrab_failure(stderr: &str) -> DdagrabProbeFailure {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("operation not permitted")
        || lower.contains("access is denied")
        || lower.contains("e_accessdenied")
        || lower.contains("0x80070005")
        || lower.contains("dxgi_error_unsupported")
    {
        DdagrabProbeFailure::PermissionDenied
    } else if lower.contains("failed to enumerate dxgi output")
        || lower.contains("dxgi_error_not_found")
        || lower.contains("0x887a0002")
    {
        DdagrabProbeFailure::NoActiveDisplay
    } else {
        DdagrabProbeFailure::Transient
    }
}

fn ddagrab_retry_cooldown(failure: DdagrabProbeFailure) -> Duration {
    match failure {
        DdagrabProbeFailure::PermissionDenied => Duration::from_secs(600),
        DdagrabProbeFailure::NoActiveDisplay | DdagrabProbeFailure::Transient => {
            Duration::from_secs(30)
        }
    }
}

/// Fast one-shot probe verifying that the local FFmpeg build supports `ddagrab` AND DXGI Desktop
/// Duplication can acquire a frame for `output_idx` in the active desktop session, returning
/// `Ok(probed_dims_opt)` on success or a classified `DdagrabProbeFailure` on failure.
fn probe_ddagrab(
    ffmpeg_path: &str,
    output_idx: u32,
) -> std::result::Result<Option<(u32, u32)>, DdagrabProbeFailure> {
    let mut cmd = Command::new(ffmpeg_path);
    crate::proxy::strip_proxy_env_on_command(&mut cmd);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "info",
        "-nostdin",
        "-f",
        "lavfi",
        "-i",
        &format!("ddagrab=output_idx={output_idx}:framerate=15:draw_mouse=0:output_fmt=bgra"),
        "-frames:v",
        "1",
        "-f",
        "null",
        "-",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let Ok(mut child) = cmd.spawn() else {
        return Err(DdagrabProbeFailure::Transient);
    };
    let err_pipe = child.stderr.take();
    // Drain stderr concurrently while polling `try_wait()` so Windows's 4 KiB pipe buffer can
    // never fill up and deadlock verbose `-loglevel info` ddagrab probes.
    let stderr_handle = err_pipe.map(|mut p| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut scratch = [0u8; 2048];
            while let Ok(n) = p.read(&mut scratch) {
                if n == 0 {
                    break;
                }
                if buf.len() < 8192 {
                    let take = n.min(8192 - buf.len());
                    buf.extend_from_slice(&scratch[..take]);
                }
            }
            buf
        })
    });
    let deadline = Instant::now() + Duration::from_millis(2500);
    let ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    crate::log_events::emit(
                        crate::log_events::LogEvent::WinDdagrabProbeTimeout {
                            output_idx: crate::log_events::Public(output_idx),
                        },
                    );
                    return Err(DdagrabProbeFailure::Transient);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(DdagrabProbeFailure::Transient);
            }
        }
    };
    let buf = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_text = String::from_utf8_lossy(&buf);
    if !ok {
        let reason = stderr_text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        if !reason.is_empty() {
            info!("Windows ddagrab probe failed for output_idx={output_idx}: {reason}");
        }
        return Err(classify_ddagrab_failure(&stderr_text));
    }
    Ok(parse_ddagrab_probed_dimensions(&stderr_text))
}

/// Select the DXGI `output_idx` matching `expected_dims` when possible (guards against DXGI
/// connector order differing from Win32 geometric monitor sort on multi-monitor / VDD hosts).
fn select_ddagrab_output_idx(
    ffmpeg_path: &str,
    preferred_idx: u32,
    expected_dims: (u32, u32),
    monitor_count: usize,
) -> std::result::Result<u32, DdagrabProbeFailure> {
    let mut saw_no_display = false;
    match probe_ddagrab(ffmpeg_path, preferred_idx) {
        Ok(dims) => {
            if preferred_idx == 0 || dims.is_none_or(|d| d == expected_dims) {
                return Ok(preferred_idx);
            }
            info!(
                "Windows ddagrab output_idx={preferred_idx} reported {:?} != target {:?}; scanning alternate DXGI outputs",
                dims, expected_dims
            );
        }
        Err(DdagrabProbeFailure::PermissionDenied) => {
            return Err(DdagrabProbeFailure::PermissionDenied);
        }
        Err(DdagrabProbeFailure::NoActiveDisplay) => {
            saw_no_display = true;
        }
        Err(DdagrabProbeFailure::Transient) => {}
    }
    if preferred_idx > 0 && monitor_count > 1 {
        let max_scan = monitor_count.min(4) as u32;
        for alt in 0..max_scan {
            if alt == preferred_idx {
                continue;
            }
            match probe_ddagrab(ffmpeg_path, alt) {
                Ok(Some(dims)) if dims == expected_dims => {
                    info!(
                        "Windows ddagrab matched target {:?} at DXGI output_idx={alt}",
                        expected_dims
                    );
                    return Ok(alt);
                }
                Err(DdagrabProbeFailure::PermissionDenied) => {
                    return Err(DdagrabProbeFailure::PermissionDenied);
                }
                Err(DdagrabProbeFailure::NoActiveDisplay) => {
                    saw_no_display = true;
                }
                _ => {}
            }
        }
    }
    if saw_no_display {
        Err(DdagrabProbeFailure::NoActiveDisplay)
    } else {
        Err(DdagrabProbeFailure::Transient)
    }
}

fn select_initial_capture_source(
    ffmpeg_path: &str,
    preferred_idx: u32,
    expected_dims: (u32, u32),
    monitor_count: usize,
    probe_ddagrab_now: bool,
) -> (WindowsCaptureSource, u32, Option<Instant>) {
    if !probe_ddagrab_now {
        return (WindowsCaptureSource::Gdigrab, preferred_idx, None);
    }
    match select_ddagrab_output_idx(ffmpeg_path, preferred_idx, expected_dims, monitor_count) {
        Ok(idx) => {
            crate::metrics::set_capture_degraded(false);
            crate::metrics::set_win_no_active_display(false);
            (WindowsCaptureSource::Ddagrab { output_idx: idx }, idx, None)
        }
        Err(failure) => {
            crate::metrics::set_capture_degraded(true);
            if failure == DdagrabProbeFailure::NoActiveDisplay {
                crate::metrics::set_win_no_active_display(true);
                crate::log_events::emit(crate::log_events::LogEvent::WinNoActiveDisplay {
                    output_idx: crate::log_events::Public(preferred_idx),
                });
            } else {
                crate::metrics::set_win_no_active_display(false);
                crate::log_events::emit(crate::log_events::LogEvent::WinDdagrabFallbackGdigrab {
                    output_idx: crate::log_events::Public(preferred_idx),
                });
            }
            (
                WindowsCaptureSource::Gdigrab,
                preferred_idx,
                Some(Instant::now() + ddagrab_retry_cooldown(failure)),
            )
        }
    }
}

fn map_monitor_point_to_px(
    src_rect: CaptureRect,
    vp: ContentViewport,
    x: f64,
    y: f64,
) -> (i32, i32) {
    let rel_x = ((x - vp.pad_x as f64) / vp.content_w.max(1) as f64).clamp(0.0, 1.0);
    let rel_y = ((y - vp.pad_y as f64) / vp.content_h.max(1) as f64).clamp(0.0, 1.0);
    let max_dx = src_rect.width.saturating_sub(1) as f64;
    let max_dy = src_rect.height.saturating_sub(1) as f64;
    let px = src_rect.x as f64 + rel_x * max_dx;
    let py = src_rect.y as f64 + rel_y * max_dy;
    (px.round() as i32, py.round() as i32)
}

fn win32_px_to_abs(px: i32, py: i32) -> (i32, i32) {
    let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) } as f64;
    let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) } as f64;
    let vw = (unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(2) - 1) as f64;
    let vh = (unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(2) - 1) as f64;

    let nx = (((px as f64 - vx) * 65535.0) / vw).clamp(0.0, 65535.0).round() as i32;
    let ny = (((py as f64 - vy) * 65535.0) / vh).clamp(0.0, 65535.0).round() as i32;
    (nx, ny)
}

fn map_monitor_point_to_win32_abs(
    src_rect: CaptureRect,
    vp: ContentViewport,
    x: f64,
    y: f64,
) -> (i32, i32) {
    let (px, py) = map_monitor_point_to_px(src_rect, vp, x, y);
    win32_px_to_abs(px, py)
}

fn send_absolute_cursor_move_px(px: i32, py: i32) {
    let (nx, ny) = win32_px_to_abs(px, py);
    let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
    send_mouse_input_raw(nx, ny, abs, 0);
}

fn query_cursor_px() -> Option<(i32, i32)> {
    let mut pt = POINT { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        Some((pt.x, pt.y))
    } else {
        None
    }
}

fn send_mouse_input_raw(dx: i32, dy: i32, flags: u32, mouse_data: u32) {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe {
        SendInput(1, &input, size_of::<INPUT>() as i32);
    }
}

const SPECIAL_KEY_TO_VK: &[(u16, u16)] = &[
    (0x33, VK_BACK),
    (0x24, VK_RETURN),
    (0x30, VK_TAB),
    (0x35, VK_ESCAPE),
    (0x75, VK_DELETE),
    (0x7E, VK_UP),
    (0x7D, VK_DOWN),
    (0x7B, VK_LEFT),
    (0x7C, VK_RIGHT),
    (0x73, VK_HOME),
    (0x77, VK_END),
    (0x74, VK_PRIOR),
    (0x79, VK_NEXT),
    (0x7A, VK_F1),
    (0x78, VK_F2),
    (0x63, VK_F3),
    (0x76, VK_F4),
    (0x60, VK_F5),
    (0x61, VK_F6),
    (0x62, VK_F7),
    (0x64, VK_F8),
    (0x65, VK_F9),
    (0x6D, VK_F10),
    (0x67, VK_F11),
    (0x6F, VK_F12),
];

fn map_special_key_to_vk(key_code: u16) -> Option<u16> {
    SPECIAL_KEY_TO_VK
        .iter()
        .find_map(|&(kc, vk)| (kc == key_code).then_some(vk))
}

fn build_vk_with_mods_inputs(vk: u16, modifiers: u8) -> Vec<INPUT> {
    let mut mods = Vec::with_capacity(4);
    if (modifiers & KEY_MOD_CTRL) != 0 {
        mods.push(VK_CONTROL);
    }
    if (modifiers & KEY_MOD_ALT) != 0 {
        mods.push(VK_MENU);
    }
    if (modifiers & KEY_MOD_META) != 0 {
        mods.push(VK_LWIN);
    }
    if (modifiers & KEY_MOD_SHIFT) != 0 {
        mods.push(VK_SHIFT);
    }
    let make_vk = |code: u16, up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: code,
                wScan: 0,
                dwFlags: if up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let mut inputs = Vec::with_capacity(mods.len() * 2 + 2);
    for &m in &mods {
        inputs.push(make_vk(m, false));
    }
    inputs.push(make_vk(vk, false));
    inputs.push(make_vk(vk, true));
    for &m in mods.iter().rev() {
        inputs.push(make_vk(m, true));
    }
    inputs
}

fn build_unicode_or_vk_inputs(ch: u16) -> Vec<INPUT> {
    // Use real virtual-key codes for printable ASCII so Windows LogonUI / Windows Hello PIN
    // password fields accept every keystroke reliably; fall back to `KEYEVENTF_UNICODE` for
    // non-ASCII characters (CJK, symbols, emoji).
    if (0x20..=0x7E).contains(&ch) {
        #[link(name = "user32")]
        extern "system" {
            fn VkKeyScanW(ch: u16) -> i16;
        }
        let scan = unsafe { VkKeyScanW(ch) };
        if scan != -1 {
            let vk = (scan & 0xFF) as u16;
            let shift = if (scan & 0x0100) != 0 {
                KEY_MOD_SHIFT
            } else {
                0
            };
            let ctrl = if (scan & 0x0200) != 0 {
                KEY_MOD_CTRL
            } else {
                0
            };
            let alt = if (scan & 0x0400) != 0 {
                KEY_MOD_ALT
            } else {
                0
            };
            return build_vk_with_mods_inputs(vk, shift | ctrl | alt);
        }
    }
    vec![
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: ch,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: ch,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
    ]
}

#[derive(Clone, Copy)]
enum WinTouchPhase {
    Down,
    Drag,
    Up,
}

enum WinInputCmd {
    MouseAt {
        src_rect: CaptureRect,
        vp: ContentViewport,
        x: f64,
        y: f64,
        flags: u32,
        also_right_up: bool,
    },
    TouchMouseAt {
        src_rect: CaptureRect,
        vp: ContentViewport,
        x: f64,
        y: f64,
        flags: u32,
        also_right_up: bool,
        phase: WinTouchPhase,
        anchor: Arc<Mutex<TouchCursorAnchor>>,
    },
    MouseRaw {
        dx: i32,
        dy: i32,
        flags: u32,
        mouse_data: u32,
    },
    KeyVk {
        vk: u16,
        modifiers: u8,
    },
    KeyUnicode(u16),
    KeyText(Vec<u16>),
    MoveToCenterIfOutside {
        src_rect: CaptureRect,
        vp: ContentViewport,
        out_w: u32,
        out_h: u32,
    },
    QueryCursor(mpsc::SyncSender<Option<POINT>>),
}

fn win32_restore_tolerance_px() -> i32 {
    let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(2) as i64;
    4 + ((8 * vw) / 65535) as i32
}

fn handle_win_touch_mouse_at(
    src_rect: CaptureRect,
    vp: ContentViewport,
    x: f64,
    y: f64,
    flags: u32,
    also_right_up: bool,
    phase: WinTouchPhase,
    anchor: &Arc<Mutex<TouchCursorAnchor>>,
) -> Option<(TouchRestorePoint, Arc<Mutex<TouchCursorAnchor>>, Instant)> {
    let pt = map_monitor_point_to_px(src_rect, vp, x, y);
    if matches!(phase, WinTouchPhase::Down) {
        if let Ok(mut a) = anchor.lock() {
            let _ = a.begin_contact(query_cursor_px());
        }
    }
    let (nx, ny) = win32_px_to_abs(pt.0, pt.1);
    send_mouse_input_raw(nx, ny, flags, 0);
    if also_right_up {
        send_absolute_cursor_move_px(pt.0, pt.1);
        let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
        send_mouse_input_raw(nx, ny, abs | MOUSEEVENTF_RIGHTUP, 0);
    }
    let Ok(mut a) = anchor.lock() else {
        return None;
    };
    a.note_injected(pt);
    if matches!(phase, WinTouchPhase::Up) {
        let req = a.end_contact(pt)?;
        let deadline = Instant::now() + Duration::from_millis(TOUCH_RESTORE_DELAY_MS);
        Some((req, anchor.clone(), deadline))
    } else {
        None
    }
}

fn inject_win_key_modified(tx: &mpsc::Sender<WinInputCmd>, key_code: Option<u16>, ch: Option<u16>, modifiers: u8) {
    #[link(name = "user32")]
    extern "system" {
        fn VkKeyScanW(ch: u16) -> i16;
    }
    if let Some(vk) = key_code.and_then(map_special_key_to_vk) {
        let _ = tx.send(WinInputCmd::KeyVk { vk, modifiers });
    } else if let Some(u) = ch {
        let ascii = (u as u8).to_ascii_uppercase();
        if u == 0x20 {
            let _ = tx.send(WinInputCmd::KeyVk {
                vk: VK_SPACE,
                modifiers,
            });
        } else if u < 0x80 && (ascii.is_ascii_uppercase() || ascii.is_ascii_digit()) {
            let _ = tx.send(WinInputCmd::KeyVk {
                vk: ascii as u16,
                modifiers,
            });
        } else {
            let scan = unsafe { VkKeyScanW(u) };
            if scan != -1 {
                let vk = (scan & 0xFF) as u16;
                let shift_flag = if (scan & 0x0100) != 0 { KEY_MOD_SHIFT } else { 0 };
                let _ = tx.send(WinInputCmd::KeyVk {
                    vk,
                    modifiers: modifiers | shift_flag,
                });
            } else {
                let _ = tx.send(WinInputCmd::KeyUnicode(u));
            }
        }
    }
}

fn inject_win_scroll_or_key(tx: &mpsc::Sender<WinInputCmd>, event: &InputEvent) {
    match *event {
        InputEvent::Scroll { dx, dy } => {
            if dy.is_finite() && dy != 0.0 {
                let delta = (dy.clamp(-500.0, 500.0).round() as i32).saturating_mul(12);
                let _ = tx.send(WinInputCmd::MouseRaw {
                    dx: 0,
                    dy: 0,
                    flags: MOUSEEVENTF_WHEEL,
                    mouse_data: delta as u32,
                });
            }
            if dx.is_finite() && dx != 0.0 {
                let delta = (dx.clamp(-500.0, 500.0).round() as i32).saturating_mul(12);
                let _ = tx.send(WinInputCmd::MouseRaw {
                    dx: 0,
                    dy: 0,
                    flags: MOUSEEVENTF_HWHEEL,
                    mouse_data: delta as u32,
                });
            }
        }
        InputEvent::KeySpecial { key_code } => {
            if let Some(vk) = map_special_key_to_vk(key_code) {
                let _ = tx.send(WinInputCmd::KeyVk { vk, modifiers: 0 });
            }
        }
        InputEvent::KeyUnicode { ch } => {
            let _ = tx.send(WinInputCmd::KeyUnicode(ch));
        }
        InputEvent::KeyText { ref text } => {
            let mut units: Vec<u16> = text.encode_utf16().take(64).collect();
            if units.last().is_some_and(|&u| (0xD800..=0xDBFF).contains(&u)) {
                units.pop();
            }
            if !units.is_empty() {
                let _ = tx.send(WinInputCmd::KeyText(units));
            }
        }
        InputEvent::KeyModified {
            key_code,
            ch,
            modifiers,
        } => inject_win_key_modified(tx, key_code, ch, modifiers),
        _ => {}
    }
}

fn build_win_mouse_cmd(
    event: &InputEvent,
    src_rect: CaptureRect,
    vp: ContentViewport,
    abs: u32,
    touch: Option<Arc<Mutex<TouchCursorAnchor>>>,
) -> Option<WinInputCmd> {
    let (x, y, flags, also_right_up, phase) = match *event {
        InputEvent::MouseDown { x, y, right_click, .. } => (
            x,
            y,
            abs
                | if right_click {
                    MOUSEEVENTF_RIGHTDOWN
                } else {
                    MOUSEEVENTF_LEFTDOWN
                },
            right_click,
            WinTouchPhase::Down,
        ),
        InputEvent::MouseMoved { x, y } if touch.is_none() => {
            (x, y, abs, false, WinTouchPhase::Drag)
        }
        InputEvent::MouseDragged { x, y } => (x, y, abs, false, WinTouchPhase::Drag),
        InputEvent::MouseUp { x, y, .. } => (x, y, abs | MOUSEEVENTF_LEFTUP, false, WinTouchPhase::Up),
        _ => return None,
    };
    Some(match touch {
        Some(anchor) => WinInputCmd::TouchMouseAt {
            src_rect,
            vp,
            x,
            y,
            flags,
            also_right_up,
            phase,
            anchor,
        },
        None => WinInputCmd::MouseAt {
            src_rect,
            vp,
            x,
            y,
            flags,
            also_right_up,
        },
    })
}

type PendingWinRestore = (TouchRestorePoint, Arc<Mutex<TouchCursorAnchor>>, Instant);

fn fire_pending_win_restore(pending: &mut Option<PendingWinRestore>) {
    if let Some((req, anchor, _)) = pending.take() {
        if let Ok(mut a) = anchor.lock() {
            if let Some((rx, ry)) = a.take_restore_if_unchanged(
                query_cursor_px(),
                req.generation,
                win32_restore_tolerance_px(),
            ) {
                send_absolute_cursor_move_px(rx, ry);
            }
        }
    }
}

fn handle_win_input_cmd(cmd: WinInputCmd, pending_restore: &mut Option<PendingWinRestore>) -> bool {
    match cmd {
        WinInputCmd::MouseAt {
            src_rect,
            vp,
            x,
            y,
            flags,
            also_right_up,
        } => {
            let (nx, ny) = map_monitor_point_to_win32_abs(src_rect, vp, x, y);
            send_mouse_input_raw(nx, ny, flags, 0);
            if also_right_up {
                send_absolute_cursor_move_px(nx, ny);
                let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
                send_mouse_input_raw(nx, ny, abs | MOUSEEVENTF_RIGHTUP, 0);
            }
        }
        WinInputCmd::TouchMouseAt {
            src_rect,
            vp,
            x,
            y,
            flags,
            also_right_up,
            phase,
            anchor,
        } => {
            *pending_restore = handle_win_touch_mouse_at(
                src_rect, vp, x, y, flags, also_right_up, phase, &anchor,
            );
        }
        WinInputCmd::MouseRaw {
            dx,
            dy,
            flags,
            mouse_data,
        } => {
            send_mouse_input_raw(dx, dy, flags, mouse_data);
        }
        WinInputCmd::KeyVk { vk, modifiers } => {
            let inputs = build_vk_with_mods_inputs(vk, modifiers);
            unsafe {
                SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32);
            }
        }
        WinInputCmd::KeyUnicode(ch) => {
            let inputs = build_unicode_or_vk_inputs(ch);
            unsafe {
                SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32);
            }
        }
        WinInputCmd::KeyText(units) => {
            for ch in units {
                let inputs = build_unicode_or_vk_inputs(ch);
                unsafe {
                    SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32);
                }
            }
        }
        WinInputCmd::MoveToCenterIfOutside {
            src_rect,
            vp,
            out_w,
            out_h,
        } => {
            if let Some(pt) = query_cursor_px() {
                let inside = pt.0 >= src_rect.x
                    && pt.0 < src_rect.x + src_rect.width as i32
                    && pt.1 >= src_rect.y
                    && pt.1 < src_rect.y + src_rect.height as i32;
                if inside {
                    return true;
                }
            }
            let (nx, ny) = map_monitor_point_to_win32_abs(
                src_rect,
                vp,
                out_w as f64 * 0.5,
                out_h as f64 * 0.5,
            );
            send_mouse_input_raw(
                nx,
                ny,
                MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE,
                0,
            );
        }
        WinInputCmd::QueryCursor(reply) => {
            let res = query_cursor_px().map(|(x, y)| POINT { x, y });
            let _ = reply.send(res);
        }
    }
    true
}

fn run_win_input_actor(rx: mpsc::Receiver<WinInputCmd>) {
    // Dedicated headless thread with zero HWNDs/hooks so `SetThreadDesktop`
    // switches seamlessly between `WinSta0\Default` and `WinSta0\Winlogon`.
    let mut pending_restore: Option<PendingWinRestore> = None;
    loop {
        let cmd = match pending_restore {
            Some((_, _, deadline)) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(c) => c,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        fire_pending_win_restore(&mut pending_restore);
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match rx.recv() {
                Ok(c) => c,
                Err(_) => break,
            },
        };
        if windows_service::is_service_worker_mode() {
            let _ = windows_service::attach_current_thread_to_input_desktop();
        }
        if !handle_win_input_cmd(cmd, &mut pending_restore) {
            break;
        }
    }
}

fn input_actor_tx() -> &'static mpsc::Sender<WinInputCmd> {
    static TX: OnceLock<mpsc::Sender<WinInputCmd>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<WinInputCmd>();
        let _ = std::thread::Builder::new()
            .name("win-input-actor".to_string())
            .spawn(move || run_win_input_actor(rx));
        tx
    })
}

struct WindowsCaptureInner {
    os_display_id: u32,
    preferred_output_idx: u32,
    allow_ddagrab: bool,
    ddagrab_retry_after: Option<Instant>,
    capture_source: WindowsCaptureSource,
    src_rect: CaptureRect,
    custom_capture_rect: Option<CaptureRect>,
    out_w: u32,
    out_h: u32,
    viewport: ContentViewport,
    max_pixel_edge: u32,
    fps: u32,
    bitrate_mbps: u32,
    encoder: String,
    ffmpeg_path: String,
    all_intra: bool,
    show_cursor: bool,
    paused: bool,
    service_mode: bool,
    active_desktop: String,
    keep_awake_token: u64,
    allow_display_sleep: bool,
    tx: FrameSender,
    proc: Option<FfmpegProcess>,
}

struct WindowsCaptureHandle {
    inner: Arc<Mutex<WindowsCaptureInner>>,
    watcher_stop: Arc<AtomicBool>,
    watcher_thread: Option<std::thread::JoinHandle<()>>,
    touch_cursor: Arc<Mutex<TouchCursorAnchor>>,
}

impl WindowsCaptureInner {
    fn source_label(&self) -> String {
        let base = match self.capture_source {
            WindowsCaptureSource::Ddagrab { output_idx } => {
                format!("DXGI ddagrab (output_idx={output_idx})")
            }
            WindowsCaptureSource::Gdigrab => "GDI gdigrab".to_string(),
        };
        if self.service_mode {
            format!("{base} [{}]", self.active_desktop)
        } else {
            base
        }
    }

    fn refresh_monitor_geometry(&mut self) {
        if let Some(custom) = self.custom_capture_rect {
            self.src_rect = custom;
        } else if let Some(mon) = enumerate_monitors()
            .into_iter()
            .find(|m| m.display_id == self.os_display_id)
        {
            self.src_rect = mon.rect;
        }
        self.viewport = compute_letterbox_viewport(
            self.src_rect.width,
            self.src_rect.height,
            self.out_w,
            self.out_h,
        );
    }

    fn maybe_upgrade_to_ddagrab(&mut self) {
        if !self.allow_ddagrab {
            return;
        }
        if self.ddagrab_retry_after.is_some_and(|t| Instant::now() < t) {
            return;
        }
        if self.service_mode && !self.active_desktop.eq_ignore_ascii_case("Default") {
            self.capture_source = WindowsCaptureSource::Gdigrab;
            return;
        }
        if !self.service_mode && is_screen_locked() {
            return;
        }
        if matches!(self.capture_source, WindowsCaptureSource::Gdigrab) {
            let mon_count = enumerate_monitors().len().max(1);
            match select_ddagrab_output_idx(
                &self.ffmpeg_path,
                self.preferred_output_idx,
                (self.src_rect.width, self.src_rect.height),
                mon_count,
            ) {
                Ok(idx) => {
                    self.ddagrab_retry_after = None;
                    self.preferred_output_idx = idx;
                    self.capture_source = WindowsCaptureSource::Ddagrab { output_idx: idx };
                    crate::metrics::set_capture_degraded(false);
                    crate::metrics::set_win_no_active_display(false);
                    info!(
                        "Windows capture upgraded from GDI gdigrab back to DXGI ddagrab (output_idx={idx}, display_id={})",
                        self.os_display_id
                    );
                }
                Err(failure) => {
                    if failure == DdagrabProbeFailure::NoActiveDisplay {
                        crate::metrics::set_capture_degraded(true);
                        crate::metrics::set_win_no_active_display(true);
                        crate::log_events::emit(crate::log_events::LogEvent::WinNoActiveDisplay {
                            output_idx: crate::log_events::Public(self.preferred_output_idx),
                        });
                    } else {
                        crate::metrics::set_win_no_active_display(false);
                    }
                    self.ddagrab_retry_after =
                        Some(Instant::now() + ddagrab_retry_cooldown(failure));
                }
            }
        }
    }

    fn spawn_ffmpeg(&mut self, w: u32, h: u32) -> Result<FfmpegProcess> {
        self.out_w = w;
        self.out_h = h;
        self.viewport = compute_letterbox_viewport(self.src_rect.width, self.src_rect.height, w, h);
        if self.service_mode && !self.active_desktop.eq_ignore_ascii_case("Default") {
            self.capture_source = WindowsCaptureSource::Gdigrab;
        }
        let spec = self.build_spec(w, h);
        let service_mode = self.service_mode;
        let lock_guard: Arc<dyn Fn() -> bool + Send + Sync> = if service_mode {
            // In service worker mode, the desktop-watcher thread hot-swaps FFmpeg across
            // `Default` <-> `Winlogon` transitions without ever closing `tx`.
            Arc::new(|| true)
        } else {
            Arc::new(is_screen_locked)
        };
        let win_desktop = if self.service_mode {
            Some(self.active_desktop.as_str())
        } else {
            None
        };
        FfmpegProcess::spawn_with_exit_guard_on_desktop(
            &spec,
            self.tx.clone(),
            Some(lock_guard),
            win_desktop,
        )
    }

    fn build_spec(&self, w: u32, h: u32) -> FfmpegPipelineSpec {
        let (input_args, video_filter_prefix) = match self.capture_source {
            WindowsCaptureSource::Ddagrab { output_idx } => (
                build_windows_ddagrab_input_args(output_idx, self.fps, self.show_cursor),
                Some("hwdownload,format=bgra".to_string()),
            ),
            WindowsCaptureSource::Gdigrab => (
                build_windows_gdigrab_input_args(self.src_rect, self.fps, self.show_cursor),
                None,
            ),
        };
        let vp = compute_letterbox_viewport(self.src_rect.width, self.src_rect.height, w, h);
        FfmpegPipelineSpec {
            ffmpeg_path: self.ffmpeg_path.clone(),
            input_args,
            video_filter_prefix,
            content_viewport: Some(vp),
            out_width: w,
            out_height: h,
            max_pixel_edge: self.max_pixel_edge,
            fps: self.fps,
            bitrate_mbps: self.bitrate_mbps,
            encoder: self.encoder.clone(),
            all_intra: self.all_intra,
        }
    }
}

impl WindowsCaptureHandle {
    fn spawn_watcher(
        inner: Arc<Mutex<WindowsCaptureInner>>,
        stop: Arc<AtomicBool>,
    ) -> Option<std::thread::JoinHandle<()>> {
        std::thread::Builder::new()
            .name("win-capture-watch".to_string())
            .spawn(move || {
                let mut next_retry_at = Instant::now();
                let mut retry_backoff_ms: u64 = 400;
                while !stop.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(250));
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let (service_mode, paused, cur_desk, exited) = {
                        let g = inner.lock().unwrap();
                        (
                            g.service_mode,
                            g.paused,
                            g.active_desktop.clone(),
                            g.proc.as_ref().is_none_or(|p| p.has_exited()),
                        )
                    };
                    if paused {
                        continue;
                    }
                    if !service_mode {
                        // In normal user mode, if FFmpeg exited during a brief lock/UAC window
                        // and the screen is now unlocked, auto-recover seamlessly without requiring
                        // a manual page reload!
                        if exited && !is_screen_locked() && Instant::now() >= next_retry_at {
                            let mut g = inner.lock().unwrap();
                            if !g.paused && g.proc.as_ref().is_none_or(|p| p.has_exited()) {
                                if let Some(mut old) = g.proc.take() {
                                    old.stop();
                                }
                                g.tx.mark_stream_discontinuity();
                                g.refresh_monitor_geometry();
                                g.maybe_upgrade_to_ddagrab();
                                let (w, h) = (g.out_w, g.out_h);
                                match g.spawn_ffmpeg(w, h) {
                                    Ok(p) => {
                                        g.proc = Some(p);
                                        retry_backoff_ms = 400;
                                        info!(
                                            "Windows capture auto-recovered after desktop unlock/UAC [{}]",
                                            g.source_label()
                                        );
                                    }
                                    Err(e) => {
                                        warn!("Windows capture auto-recovery retry failed: {e:#}");
                                        next_retry_at =
                                            Instant::now() + Duration::from_millis(retry_backoff_ms);
                                        retry_backoff_ms = (retry_backoff_ms * 2).min(3_000);
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    // Service worker mode: watch `Default` <-> `Winlogon` desktop transitions and
                    // hot-swap FFmpeg onto the active desktop while keeping `tx` alive.
                    let observed_desk = windows_service::active_input_desktop_name()
                        .unwrap_or_else(|| "Winlogon".to_string());
                    let desk_changed = !observed_desk.eq_ignore_ascii_case(&cur_desk);
                    if !desk_changed && !exited {
                        retry_backoff_ms = 400;
                        continue;
                    }
                    if Instant::now() < next_retry_at && !desk_changed {
                        continue;
                    }
                    let mut g = inner.lock().unwrap();
                    if g.paused || stop.load(Ordering::Acquire) {
                        continue;
                    }
                    let prev_desk = g.active_desktop.clone();
                    g.active_desktop = observed_desk.clone();
                    if let Some(mut old) = g.proc.take() {
                        old.stop();
                    }
                    g.tx.mark_stream_discontinuity();
                    if observed_desk.eq_ignore_ascii_case("Default") {
                        g.refresh_monitor_geometry();
                        g.maybe_upgrade_to_ddagrab();
                    } else {
                        g.capture_source = WindowsCaptureSource::Gdigrab;
                    }
                    let (w, h) = (g.out_w, g.out_h);
                    match g.spawn_ffmpeg(w, h) {
                        Ok(p) => {
                            g.proc = Some(p);
                            retry_backoff_ms = 400;
                            if desk_changed {
                                info!(
                                    "Windows service capture hot-swapped desktop {} -> {} [{}]",
                                    prev_desk,
                                    observed_desk,
                                    g.source_label()
                                );
                            } else {
                                info!(
                                    "Windows service capture restarted on desktop {} [{}]",
                                    observed_desk,
                                    g.source_label()
                                );
                            }
                        }
                        Err(e) => {
                            warn!(
                                "Windows service capture switch to desktop {} failed (will retry): {e:#}",
                                observed_desk
                            );
                            next_retry_at = Instant::now() + Duration::from_millis(retry_backoff_ms);
                            retry_backoff_ms = (retry_backoff_ms * 2).min(2_500);
                        }
                    }
                }
            })
            .ok()
    }
}

impl CaptureHandle for WindowsCaptureHandle {
    fn display_id(&self) -> Option<u32> {
        let id = self.inner.lock().unwrap().os_display_id;
        (id != 0).then_some(id)
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        let (fps, bitrate, edge) = {
            let g = self.inner.lock().unwrap();
            (g.fps, g.bitrate_mbps, g.max_pixel_edge)
        };
        self.reconfigure(width, height, fps, bitrate, 1, edge)
    }

    fn set_paused(&mut self, paused: bool) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if paused {
            if g.paused && g.proc.is_none() {
                return Ok(());
            }
            g.paused = true;
            if let Some(mut p) = g.proc.take() {
                p.stop();
            }
            windows_service::update_keep_awake(g.keep_awake_token, false, g.allow_display_sleep);
            info!(
                "Windows capture paused [{} display_id={} {}x{}] (FFmpeg stopped)",
                g.source_label(),
                g.os_display_id,
                g.out_w,
                g.out_h
            );
            return Ok(());
        }

        if !g.paused && g.proc.as_ref().is_some_and(|p| !p.has_exited()) {
            return Ok(());
        }
        if !g.service_mode && is_screen_locked() {
            debug!(
                "Windows capture resume deferred while desktop is still locked (display_id={})",
                g.os_display_id
            );
            return Ok(());
        }
        if let Some(mut p) = g.proc.take() {
            p.stop();
        }
        g.tx.mark_stream_discontinuity();
        g.paused = false;
        if g.service_mode {
            g.active_desktop = windows_service::active_input_desktop_name()
                .unwrap_or_else(|| "Default".to_string());
        }
        g.refresh_monitor_geometry();
        g.maybe_upgrade_to_ddagrab();
        let (w, h) = (g.out_w, g.out_h);
        match g.spawn_ffmpeg(w, h) {
            Ok(p) => {
                g.proc = Some(p);
                windows_service::update_keep_awake(g.keep_awake_token, true, g.allow_display_sleep);
                info!(
                    "Windows capture resumed [{} display_id={} {}x{}] (FFmpeg restarted)",
                    g.source_label(),
                    g.os_display_id,
                    g.out_w,
                    g.out_h
                );
                Ok(())
            }
            Err(e) => {
                g.paused = true;
                windows_service::update_keep_awake(
                    g.keep_awake_token,
                    false,
                    g.allow_display_sleep,
                );
                Err(e)
            }
        }
    }

    fn set_low_power_flags(&mut self, flags: u32) -> Result<()> {
        let allow_display_sleep = (flags & 2) != 0;
        let mut g = self.inner.lock().unwrap();
        g.allow_display_sleep = allow_display_sleep;
        if !g.paused {
            windows_service::update_keep_awake(g.keep_awake_token, true, allow_display_sleep);
        }
        Ok(())
    }

    fn set_show_cursor(&mut self, show_cursor: bool) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.show_cursor == show_cursor
            && (g.paused || g.proc.as_ref().is_some_and(|p| !p.has_exited()))
        {
            return Ok(());
        }
        let prev = g.show_cursor;
        g.show_cursor = show_cursor;
        if g.paused {
            return Ok(());
        }
        if let Some(mut p) = g.proc.take() {
            p.stop();
        }
        g.tx.mark_stream_discontinuity();
        let (w, h) = (g.out_w, g.out_h);
        match g.spawn_ffmpeg(w, h) {
            Ok(p) => {
                g.proc = Some(p);
                Ok(())
            }
            Err(e) => {
                g.show_cursor = prev;
                Err(e)
            }
        }
    }

    fn reconfigure(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_mbps: u32,
        _hidpi: u32,
        max_pixel_edge: u32,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if max_pixel_edge >= 320 {
            g.max_pixel_edge = max_pixel_edge;
        }
        let (w, h) = clamp_pixel_dimensions(width, height, g.max_pixel_edge);
        g.out_w = w;
        g.out_h = h;
        if fps > 0 {
            g.fps = fps;
        }
        if bitrate_mbps > 0 {
            g.bitrate_mbps = bitrate_mbps;
        }
        g.refresh_monitor_geometry();
        if g.paused {
            return Ok(());
        }
        if let Some(mut p) = g.proc.take() {
            p.stop();
        }
        g.tx.mark_stream_discontinuity();
        g.maybe_upgrade_to_ddagrab();
        g.proc = Some(g.spawn_ffmpeg(w, h)?);
        Ok(())
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()> {
        self.inject_input_with_sidecar_touch(event, false)
    }

    fn inject_input_with_sidecar_touch(&self, event: &InputEvent, sidecar_touch: bool) -> Result<()> {
        let (src_rect, vp) = {
            let g = self.inner.lock().unwrap();
            (g.src_rect, g.viewport)
        };
        let tx = input_actor_tx();
        let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
        if let Some(cmd) = build_win_mouse_cmd(
            event,
            src_rect,
            vp,
            abs,
            sidecar_touch.then(|| self.touch_cursor.clone()),
        ) {
            let _ = tx.send(cmd);
        } else {
            inject_win_scroll_or_key(tx, event);
        }
        Ok(())
    }

    fn move_cursor_to_display(&self) -> Result<()> {
        let (src_rect, vp, out_w, out_h) = {
            let g = self.inner.lock().unwrap();
            (g.src_rect, g.viewport, g.out_w, g.out_h)
        };
        let _ = input_actor_tx().send(WinInputCmd::MoveToCenterIfOutside {
            src_rect,
            vp,
            out_w,
            out_h,
        });
        Ok(())
    }

    fn query_cursor(&self) -> Option<CursorState> {
        let (src_rect, vp, out_w, out_h) = {
            let g = self.inner.lock().unwrap();
            (g.src_rect, g.viewport, g.out_w, g.out_h)
        };
        let (rtx, rrx) = mpsc::sync_channel(1);
        input_actor_tx().send(WinInputCmd::QueryCursor(rtx)).ok()?;
        let pt = rrx.recv_timeout(Duration::from_millis(80)).ok()??;
        let inside = pt.x >= src_rect.x
            && pt.x < src_rect.x + src_rect.width as i32
            && pt.y >= src_rect.y
            && pt.y < src_rect.y + src_rect.height as i32;
        if inside {
            let rel_x = (pt.x - src_rect.x) as f64
                / src_rect.width.saturating_sub(1).max(1) as f64;
            let rel_y = (pt.y - src_rect.y) as f64
                / src_rect.height.saturating_sub(1).max(1) as f64;
            let lx = (vp.pad_x as f64 + rel_x * vp.content_w.saturating_sub(1) as f64)
                .round()
                .clamp(0.0, out_w.saturating_sub(1) as f64) as u32;
            let ly = (vp.pad_y as f64 + rel_y * vp.content_h.saturating_sub(1) as f64)
                .round()
                .clamp(0.0, out_h.saturating_sub(1) as f64) as u32;
            Some(CursorState {
                x: lx,
                y: ly,
                visible: true,
            })
        } else {
            Some(CursorState {
                x: 0,
                y: 0,
                visible: false,
            })
        }
    }

    fn stop(&mut self) {
        self.watcher_stop.store(true, Ordering::Release);
        if let Ok(mut a) = self.touch_cursor.lock() {
            a.cancel();
        }
        if let Some(t) = self.watcher_thread.take() {
            let _ = t.join();
        }
        let mut g = self.inner.lock().unwrap();
        g.paused = true;
        if let Some(mut p) = g.proc.take() {
            p.stop();
        }
        windows_service::release_keep_awake(g.keep_awake_token);
        g.tx.close();
    }

    fn backend_label(&self) -> Option<String> {
        let g = self.inner.lock().unwrap();
        Some(format!("{} / {}", g.source_label(), g.encoder))
    }

    fn last_runtime_error(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .proc
            .as_ref()
            .and_then(|p| p.last_stderr())
    }

    fn save_screenshot_png(&self, dest: &std::path::Path) -> Result<()> {
        let (ffmpeg_path, src_rect, service_mode, active_desk) = {
            let g = self.inner.lock().unwrap();
            (
                g.ffmpeg_path.clone(),
                g.src_rect,
                g.service_mode,
                g.active_desktop.clone(),
            )
        };
        capture_windows_rect_png(&ffmpeg_path, src_rect, service_mode, &active_desk, dest)
    }
}

impl Drop for WindowsCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn capture_windows_rect_png(
    ffmpeg_path: &str,
    src_rect: CaptureRect,
    service_mode: bool,
    active_desk: &str,
    dest: &std::path::Path,
) -> Result<()> {
    let bin = if ffmpeg_path.trim().is_empty() {
        "ffmpeg"
    } else {
        ffmpeg_path.trim()
    };
    let abs_dest = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        std::env::current_dir()?.join(dest)
    };
    let args = vec![
        "-y".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-f".to_string(),
        "gdigrab".to_string(),
        "-offset_x".to_string(),
        src_rect.x.to_string(),
        "-offset_y".to_string(),
        src_rect.y.to_string(),
        "-video_size".to_string(),
        format!("{}x{}", src_rect.width, src_rect.height),
        "-i".to_string(),
        "desktop".to_string(),
        "-frames:v".to_string(),
        "1".to_string(),
        abs_dest.display().to_string(),
    ];
    if service_mode {
        let mut child = windows_service::spawn_process_on_desktop(bin, &args, active_desk)?;
        let code = child.wait_with_timeout(10_000)?;
        if code != 0 {
            let _ = std::fs::remove_file(&abs_dest);
            return Err(anyhow!(
                "ffmpeg gdigrab 在桌面 {active_desk:?} 截屏失败（退出码 {code}）"
            ));
        }
        let non_empty = std::fs::metadata(&abs_dest).is_ok_and(|m| m.len() > 0);
        if !non_empty {
            let _ = std::fs::remove_file(&abs_dest);
            return Err(anyhow!(
                "ffmpeg gdigrab 在桌面 {active_desk:?} 截屏失败（未生成有效 PNG）"
            ));
        }
        return Ok(());
    }
    let mut cmd = std::process::Command::new(bin);
    crate::proxy::strip_proxy_env_on_command(&mut cmd);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let status = cmd.args(&args).stdin(Stdio::null()).status()?;
    if !status.success() {
        let _ = std::fs::remove_file(&abs_dest);
        return Err(anyhow::anyhow!("ffmpeg gdigrab 截屏失败: {status}"));
    }
    if !std::fs::metadata(&abs_dest).is_ok_and(|m| m.len() > 0) {
        let _ = std::fs::remove_file(&abs_dest);
        return Err(anyhow::anyhow!("ffmpeg gdigrab 未生成有效 PNG 文件"));
    }
    Ok(())
}

fn read_windows_mem_bytes() -> u64 {
    unsafe {
        let mut st: MEMORYSTATUSEX = zeroed();
        st.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut st) != 0 {
            return st.ullTotalPhys;
        }
    }
    16 * 1024 * 1024 * 1024
}

impl DisplayBackend for WindowsBackend {
    fn capabilities(&self) -> crate::platform::PlatformCapabilities {
        let svc = windows_service::is_service_worker_mode();
        let non_interactive = !svc && windows_service::is_non_interactive_desktop();
        crate::platform::PlatformCapabilities {
            hidpi: false,
            virtual_display: false,
            screen_lock_detection: true,
            live_abr_quality: false,
            true_capture_pause: true,
            accessibility_permission_required: false,
            accessibility_granted: true,
            screen_recording_permission_required: non_interactive,
            screen_recording_granted: !non_interactive,
            secure_desktop_capture: svc,
            can_send_sas: svc,
            sidecar_touch: false,
        }
    }

    fn request_permission(&self, kind: &str) -> Result<String> {
        if let Some(msg) = windows_service::non_interactive_desktop_warning() {
            return Ok(msg);
        }
        if windows_service::is_service_worker_mode() {
            return Ok(
                "Windows 系统服务模式运行正常（LocalSystem 交互控制台会话，已支持锁屏 Winlogon 与 UAC 远程解锁）。".to_string()
            );
        }
        let _ = kind;
        Ok("Windows 本地可交互桌面检测通过。如需在锁屏界面或 UAC 弹窗下继续查看并远程解锁，请以管理员身份运行 `idis daemon install`。".to_string())
    }

    fn send_secure_attention_sequence(&self) -> Result<()> {
        if !windows_service::is_service_worker_mode() {
            anyhow::bail!(
                "发送 Ctrl+Alt+Del (SAS) 需要 Windows 系统服务模式：请以管理员身份运行 `idis daemon install` 安装并启动服务"
            );
        }
        windows_service::send_sas()
    }

    fn lock_host_screen(&self) -> Result<()> {
        windows_service::lock_console_workstation()
    }

    fn main_display_id(&self) -> u32 {
        enumerate_monitors()
            .into_iter()
            .find(|m| m.is_primary)
            .map(|m| m.display_id)
            .unwrap_or(1)
    }

    fn display_bounds(&self, display_id: u32) -> Option<(i32, i32, u32, u32)> {
        let mons = enumerate_monitors();
        let target = if display_id == 0 {
            mons.into_iter().find(|m| m.is_primary)
        } else {
            mons.into_iter().find(|m| m.display_id == display_id)
        }?;
        Some((target.rect.x, target.rect.y, target.rect.width, target.rect.height))
    }

    fn list_additional_displays(&self) -> Vec<(u32, String, i32, i32, u32, u32)> {
        enumerate_monitors()
            .into_iter()
            .filter(|m| !m.is_primary)
            .map(|m| {
                (
                    m.display_id,
                    m.name,
                    m.rect.x,
                    m.rect.y,
                    m.rect.width,
                    m.rect.height,
                )
            })
            .collect()
    }

    fn save_display_screenshot_png(
        &self,
        display_id: u32,
        ffmpeg_path: &str,
        dest: &std::path::Path,
    ) -> Result<()> {
        let mons = enumerate_monitors();
        let rect = if display_id == 0 {
            mons.iter()
                .find(|m| m.is_primary)
                .or_else(|| mons.first())
                .map(|m| m.rect)
        } else {
            mons.iter()
                .find(|m| m.display_id == display_id)
                .map(|m| m.rect)
        }
        .ok_or_else(|| anyhow!("目标显示器（ID {display_id}）不存在或已断开"))?;
        let svc = windows_service::is_service_worker_mode();
        let desk = if svc {
            windows_service::active_input_desktop_name().unwrap_or_else(|| "Default".to_string())
        } else {
            "Default".to_string()
        };
        capture_windows_rect_png(ffmpeg_path, rect, svc, &desk, dest)
    }

    fn host_system_info(&self, override_host_name: &str) -> HostSystemInfo {
        let host_name = if override_host_name.is_empty() {
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsHost".to_string())
        } else {
            override_host_name.to_string()
        };
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(4);
        HostSystemInfo {
            user_name: std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string()),
            host_name,
            os_version: "Windows".to_string(),
            physical_memory: read_windows_mem_bytes(),
            cpu_count,
        }
    }

    fn publish_bonjour(
        &self,
        service_name: &str,
        telemetry_port: u16,
        data_port: u16,
    ) -> Result<Box<dyn BonjourHandle>> {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsHost".to_string());
        publish_mdns(service_name, &host, telemetry_port, data_port)
    }

    fn windows_firewall_inbound_status(&self) -> WindowsFirewallInboundStatus {
        query_windows_firewall_inbound_status()
    }

    fn is_capture_degraded(&self) -> bool {
        crate::metrics::is_capture_degraded()
    }

    fn is_win_no_active_display(&self) -> bool {
        crate::metrics::is_win_no_active_display()
    }

    fn list_physical_monitors(&self) -> Vec<crate::platform::PhysicalMonitorInfo> {
        win_ddc_list_monitors()
    }

    fn set_monitor_input(&self, monitor_match: &str, input_code: u8) -> Result<String> {
        win_ddc_set_input(monitor_match, input_code)
    }

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
        if let Some(msg) = windows_service::non_interactive_desktop_warning() {
            return Err(anyhow!(msg));
        }
        let monitors = enumerate_monitors();
        let mon_idx = if params.mode == crate::config::CaptureMode::Main {
            0
        } else if params.display_id > 0 {
            // Match 1-based OS `display_id` directly (display_id=1 -> primary, display_id=2 -> secondary)
            // instead of indexing with raw 1-based ID (which was off by one on multi-monitor hosts).
            monitors
                .iter()
                .position(|m| m.display_id == params.display_id)
                .unwrap_or_else(|| {
                    (params.display_id as usize)
                        .saturating_sub(1)
                        .min(monitors.len().saturating_sub(1))
                })
        } else if params.mode == crate::config::CaptureMode::Extend && monitors.len() >= 2 {
            info!(
                "Windows Extend mode: auto-selecting secondary/virtual monitor #1 (of {} displays) as extended screen",
                monitors.len()
            );
            1
        } else {
            if params.mode == crate::config::CaptureMode::Extend && monitors.len() <= 1 {
                info!(
                    "Windows Extend mode requested, but only 1 display detected (no virtual display driver installed) — falling back to mirroring main display"
                );
            }
            0
        };
        let chosen_mon = &monitors[mon_idx];
        let src_rect = params.capture_rect.unwrap_or(chosen_mon.rect);
        let (out_w, out_h) =
            clamp_pixel_dimensions(params.width, params.height, params.max_pixel_edge);
        let allow_ddagrab = params.capture_rect.is_none();
        let viewport = compute_letterbox_viewport(src_rect.width, src_rect.height, out_w, out_h);
        let encoder = resolve_windows_encoder(&params.ffmpeg_path, &params.encoder);

        let service_mode = windows_service::is_service_worker_mode();
        let active_desktop = if service_mode {
            windows_service::active_input_desktop_name().unwrap_or_else(|| "Default".to_string())
        } else {
            "Default".to_string()
        };
        let on_secure_desktop =
            service_mode && !active_desktop.eq_ignore_ascii_case("Default");
        let start_paused = params.start_paused || (is_screen_locked() && !service_mode);
        // Defer DXGI probing when disabled, on secure desktop, or starting paused so a
        // lock-screen reconnect never poisons `capture_source` into a permanent `gdigrab` downgrade.
        let (capture_source, preferred_output_idx, ddagrab_retry_after) =
            select_initial_capture_source(
                &params.ffmpeg_path,
                mon_idx as u32,
                (src_rect.width, src_rect.height),
                monitors.len(),
                allow_ddagrab && !on_secure_desktop && !start_paused,
            );

        let (tx, rx) = if params.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(4)
        };
        let keep_awake_token = windows_service::alloc_keep_awake_token();
        let mut inner_state = WindowsCaptureInner {
            os_display_id: chosen_mon.display_id,
            preferred_output_idx,
            allow_ddagrab,
            ddagrab_retry_after,
            capture_source,
            src_rect,
            custom_capture_rect: params.capture_rect,
            out_w,
            out_h,
            viewport,
            max_pixel_edge: params.max_pixel_edge,
            fps: params.fps,
            bitrate_mbps: params.bitrate_mbps,
            encoder,
            ffmpeg_path: params.ffmpeg_path.clone(),
            all_intra: params.all_intra,
            show_cursor: params.show_cursor,
            paused: start_paused,
            service_mode,
            active_desktop,
            keep_awake_token,
            allow_display_sleep: false,
            tx,
            proc: None,
        };
        if start_paused {
            info!(
                "Windows capture initialized in paused state (host locked): monitor #{} (display_id={}) rect=({},{} {}x{}) -> output={}x{} (ddagrab probe deferred until unlock)",
                mon_idx,
                chosen_mon.display_id,
                src_rect.x,
                src_rect.y,
                src_rect.width,
                src_rect.height,
                out_w,
                out_h
            );
        } else {
            info!(
                "Windows capture source [{}]: monitor #{} (display_id={}) rect=({},{} {}x{}) -> output={}x{} (content={}x{} pad=({},{}))",
                inner_state.source_label(),
                mon_idx,
                chosen_mon.display_id,
                src_rect.x,
                src_rect.y,
                src_rect.width,
                src_rect.height,
                out_w,
                out_h,
                viewport.content_w,
                viewport.content_h,
                viewport.pad_x,
                viewport.pad_y
            );
            inner_state.proc = Some(inner_state.spawn_ffmpeg(out_w, out_h)?);
            windows_service::update_keep_awake(keep_awake_token, true, false);
        }
        let inner = Arc::new(Mutex::new(inner_state));
        let watcher_stop = Arc::new(AtomicBool::new(false));
        let watcher_thread = WindowsCaptureHandle::spawn_watcher(inner.clone(), watcher_stop.clone());
        let handle = WindowsCaptureHandle {
            inner,
            watcher_stop,
            watcher_thread,
            touch_cursor: Arc::new(Mutex::new(TouchCursorAnchor::default())),
        };
        Ok((Box::new(handle), rx))
    }
}

#[repr(C)]
struct WinPhysicalMonitor {
    handle: *mut std::ffi::c_void,
    description: [u16; 128],
}

type DxvaGetCountFn = unsafe extern "system" fn(HMONITOR, *mut u32) -> BOOL;
type DxvaGetMonsFn = unsafe extern "system" fn(HMONITOR, u32, *mut WinPhysicalMonitor) -> BOOL;
type DxvaDestroyMonsFn = unsafe extern "system" fn(u32, *const WinPhysicalMonitor) -> BOOL;
type DxvaGetVcpFn =
    unsafe extern "system" fn(*mut std::ffi::c_void, u8, *mut i32, *mut u32, *mut u32) -> BOOL;
type DxvaSetVcpFn = unsafe extern "system" fn(*mut std::ffi::c_void, u8, u32) -> BOOL;

struct DxvaDdcApi {
    hmod: *mut std::ffi::c_void,
    get_count: DxvaGetCountFn,
    get_mons: DxvaGetMonsFn,
    destroy_mons: DxvaDestroyMonsFn,
    get_vcp: DxvaGetVcpFn,
    set_vcp: DxvaSetVcpFn,
}

impl DxvaDdcApi {
    fn load() -> Option<Self> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        let mut dll_w: Vec<u16> = "dxva2.dll".encode_utf16().collect();
        dll_w.push(0);
        let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if hmod.is_null() {
            return None;
        }
        unsafe {
            let (Some(p1), Some(p2), Some(p3), Some(p4), Some(p5)) = (
                GetProcAddress(hmod, c"GetNumberOfPhysicalMonitorsFromHMONITOR".as_ptr() as *const u8),
                GetProcAddress(hmod, c"GetPhysicalMonitorsFromHMONITOR".as_ptr() as *const u8),
                GetProcAddress(hmod, c"DestroyPhysicalMonitors".as_ptr() as *const u8),
                GetProcAddress(hmod, c"GetVCPFeatureAndVCPFeatureReply".as_ptr() as *const u8),
                GetProcAddress(hmod, c"SetVCPFeature".as_ptr() as *const u8),
            ) else {
                FreeLibrary(hmod);
                return None;
            };
            let get_count: DxvaGetCountFn = std::mem::transmute(p1);
            let get_mons: DxvaGetMonsFn = std::mem::transmute(p2);
            let destroy_mons: DxvaDestroyMonsFn = std::mem::transmute(p3);
            let get_vcp: DxvaGetVcpFn = std::mem::transmute(p4);
            let set_vcp: DxvaSetVcpFn = std::mem::transmute(p5);
            Some(Self {
                hmod,
                get_count,
                get_mons,
                destroy_mons,
                get_vcp,
                set_vcp,
            })
        }
    }
}

impl Drop for DxvaDdcApi {
    fn drop(&mut self) {
        if !self.hmod.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::FreeLibrary(self.hmod);
            }
        }
    }
}

unsafe extern "system" fn collect_hmonitors_cb(
    hm: HMONITOR,
    _hdc: HDC,
    _rc: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = &mut *(lparam as *mut Vec<HMONITOR>);
    list.push(hm);
    1
}

fn enumerate_hmonitors_for_ddc() -> Vec<HMONITOR> {
    if windows_service::is_service_worker_mode() {
        let _ = windows_service::attach_current_thread_to_input_desktop();
    }
    let mut hmons: Vec<HMONITOR> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(collect_hmonitors_cb),
            (&mut hmons as *mut Vec<HMONITOR>) as LPARAM,
        );
    }
    hmons
}

fn decode_utf16_z(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn win_ddc_list_monitors() -> Vec<crate::platform::PhysicalMonitorInfo> {
    let Some(api) = DxvaDdcApi::load() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut idx = 0u32;
    for hm in enumerate_hmonitors_for_ddc() {
        let mut cnt = 0u32;
        if unsafe { (api.get_count)(hm, &mut cnt) } == 0 || cnt == 0 {
            continue;
        }
        let mut arr: Vec<WinPhysicalMonitor> = (0..cnt)
            .map(|_| WinPhysicalMonitor {
                handle: std::ptr::null_mut(),
                description: [0u16; 128],
            })
            .collect();
        if unsafe { (api.get_mons)(hm, cnt, arr.as_mut_ptr()) } == 0 {
            continue;
        }
        for mon in &arr {
            let mut vct = 0i32;
            let mut cur = 0u32;
            let mut max = 0u32;
            let ok = unsafe { (api.get_vcp)(mon.handle, 0x60, &mut vct, &mut cur, &mut max) } != 0;
            let name = decode_utf16_z(&mon.description);
            let current_input = ok.then_some((cur & 0xFF) as u8);
            let current_input_label = current_input
                .map(crate::platform::format_vcp_input_label)
                .unwrap_or_else(|| "未知".to_string());
            out.push(crate::platform::PhysicalMonitorInfo {
                index: idx,
                id: format!("dxva:{idx}"),
                name: if name.is_empty() {
                    format!("Monitor {}", idx + 1)
                } else {
                    name
                },
                ddc_supported: ok,
                current_input,
                current_input_label,
            });
            idx = idx.saturating_add(1);
        }
        unsafe {
            (api.destroy_mons)(cnt, arr.as_ptr());
        }
    }
    out
}

fn win_ddc_set_input(monitor_match: &str, input_code: u8) -> Result<String> {
    let api = DxvaDdcApi::load().ok_or_else(|| anyhow!("无法加载 dxva2.dll"))?;
    let needle = monitor_match.trim().to_ascii_lowercase();
    let mut idx = 0u32;
    let mut matched_name: Option<String> = None;
    let mut last_err: Option<u32> = None;
    for hm in enumerate_hmonitors_for_ddc() {
        let mut cnt = 0u32;
        if unsafe { (api.get_count)(hm, &mut cnt) } == 0 || cnt == 0 {
            continue;
        }
        let mut arr: Vec<WinPhysicalMonitor> = (0..cnt)
            .map(|_| WinPhysicalMonitor {
                handle: std::ptr::null_mut(),
                description: [0u16; 128],
            })
            .collect();
        if unsafe { (api.get_mons)(hm, cnt, arr.as_mut_ptr()) } == 0 {
            continue;
        }
        for mon in &arr {
            let desc = decode_utf16_z(&mon.description);
            let id = format!("dxva:{idx}");
            let is_match = needle.is_empty()
                || desc.to_ascii_lowercase().contains(&needle)
                || id.contains(&needle);
            if matched_name.is_none() && is_match {
                let mut ok = false;
                for _ in 0..2 {
                    if unsafe { (api.set_vcp)(mon.handle, 0x60, input_code as u32) } != 0 {
                        ok = true;
                        break;
                    }
                    last_err = Some(unsafe { windows_sys::Win32::Foundation::GetLastError() });
                    std::thread::sleep(Duration::from_millis(40));
                }
                if ok {
                    matched_name = Some(if desc.is_empty() {
                        format!("Monitor {}", idx + 1)
                    } else {
                        desc
                    });
                }
            }
            idx = idx.saturating_add(1);
        }
        unsafe {
            (api.destroy_mons)(cnt, arr.as_ptr());
        }
        if matched_name.is_some() {
            break;
        }
    }
    matched_name.ok_or_else(|| {
        anyhow!(
            "Windows DDC/CI VCP 0x60 切源失败（可能无物理显示器或显示器未开启 DDC/CI，last_err={last_err:?}）"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_ddagrab_failure_distinguishes_permission_denied_and_transient() {
        assert_eq!(
            classify_ddagrab_failure("ddagrab: Operation not permitted"),
            DdagrabProbeFailure::PermissionDenied
        );
        assert_eq!(
            classify_ddagrab_failure("DXGI error: E_ACCESSDENIED (0x80070005)"),
            DdagrabProbeFailure::PermissionDenied
        );
        assert_eq!(
            classify_ddagrab_failure("Failed to open desktop: Access is denied."),
            DdagrabProbeFailure::PermissionDenied
        );
        assert_eq!(
            classify_ddagrab_failure("DuplicateOutput failed: DXGI_ERROR_UNSUPPORTED"),
            DdagrabProbeFailure::PermissionDenied
        );
        assert_eq!(
            classify_ddagrab_failure("Failed to enumerate DXGI output 0"),
            DdagrabProbeFailure::NoActiveDisplay
        );
        assert_eq!(
            classify_ddagrab_failure("DXGI_ERROR_NOT_FOUND (0x887a0002)"),
            DdagrabProbeFailure::NoActiveDisplay
        );
        assert_eq!(
            classify_ddagrab_failure("DXGI_ERROR_WAIT_TIMEOUT"),
            DdagrabProbeFailure::Transient
        );
        assert_eq!(
            classify_ddagrab_failure(""),
            DdagrabProbeFailure::Transient
        );
        assert_eq!(
            ddagrab_retry_cooldown(DdagrabProbeFailure::PermissionDenied),
            Duration::from_secs(600)
        );
        assert_eq!(
            ddagrab_retry_cooldown(DdagrabProbeFailure::NoActiveDisplay),
            Duration::from_secs(30)
        );
        assert_eq!(
            ddagrab_retry_cooldown(DdagrabProbeFailure::Transient),
            Duration::from_secs(30)
        );
    }
}
