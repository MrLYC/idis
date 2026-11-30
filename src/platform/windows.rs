use crate::config::CaptureRect;
use crate::platform::ffmpeg_capture::{
    build_windows_ddagrab_input_args, build_windows_gdigrab_input_args, compute_letterbox_viewport,
    parse_ddagrab_probed_dimensions, ContentViewport, FfmpegPipelineSpec, FfmpegProcess,
};
use crate::platform::mdns::publish_mdns;
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, latest_frame_channel, BonjourHandle,
    CaptureHandle, CaptureParams, CursorState, DisplayBackend, FrameReceiver, FrameSender,
    HostSystemInfo,
};
use crate::protocol::messages::{
    InputEvent, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_META, KEY_MOD_SHIFT,
};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info};
use windows_sys::Win32::Foundation::{BOOL, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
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
    VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN,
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

/// Native zero-subprocess Windows lock-screen detection via `OpenInputDesktop(DESKTOP_SWITCHDESKTOP)`.
/// Returns `true` only after an interactive unlocked desktop has been observed at least once,
/// preventing false positives in headless/service CI environments.
pub fn is_screen_locked() -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
    #[link(name = "user32")]
    extern "system" {
        fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
        fn CloseDesktop(h_desktop: isize) -> i32;
    }
    static SEEN_UNLOCKED: AtomicBool = AtomicBool::new(false);
    let h = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
    if h != 0 {
        unsafe {
            CloseDesktop(h);
        }
        SEEN_UNLOCKED.store(true, Ordering::Relaxed);
        false
    } else {
        SEEN_UNLOCKED.load(Ordering::Relaxed)
    }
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
    hmon: HMONITOR,
    rect: CaptureRect,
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

/// Fast one-shot probe verifying that the local FFmpeg build supports `ddagrab` AND DXGI Desktop
/// Duplication can acquire a frame for `output_idx` in the active desktop session, returning
/// `Some(probed_dims_opt)` on success.
fn probe_ddagrab(ffmpeg_path: &str, output_idx: u32) -> Option<Option<(u32, u32)>> {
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
        return None;
    };
    let mut err_pipe = child.stderr.take();
    let deadline = Instant::now() + Duration::from_millis(2500);
    let ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    info!(
                        "Windows ddagrab probe timed out (2500ms) for output_idx={output_idx}"
                    );
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut buf = Vec::new();
    if let Some(ref mut p) = err_pipe {
        let _ = p.take(4096).read_to_end(&mut buf);
    }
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
        return None;
    }
    Some(parse_ddagrab_probed_dimensions(&stderr_text))
}

/// Select the DXGI `output_idx` matching `expected_dims` when possible (guards against DXGI
/// connector order differing from Win32 geometric monitor sort on multi-monitor / VDD hosts).
fn select_ddagrab_output_idx(
    ffmpeg_path: &str,
    preferred_idx: u32,
    expected_dims: (u32, u32),
    monitor_count: usize,
) -> Option<u32> {
    if let Some(dims) = probe_ddagrab(ffmpeg_path, preferred_idx) {
        if preferred_idx == 0 || dims.is_none_or(|d| d == expected_dims) {
            return Some(preferred_idx);
        }
        info!(
            "Windows ddagrab output_idx={preferred_idx} reported {:?} != target {:?}; scanning alternate DXGI outputs",
            dims, expected_dims
        );
    }
    if preferred_idx > 0 && monitor_count > 1 {
        let max_scan = monitor_count.min(4) as u32;
        for alt in 0..max_scan {
            if alt == preferred_idx {
                continue;
            }
            if let Some(Some(dims)) = probe_ddagrab(ffmpeg_path, alt) {
                if dims == expected_dims {
                    info!(
                        "Windows ddagrab matched target {:?} at DXGI output_idx={alt}",
                        expected_dims
                    );
                    return Some(alt);
                }
            }
        }
    }
    None
}

fn send_mouse_input(dx: i32, dy: i32, flags: u32, mouse_data: u32) {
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

fn map_special_key_to_vk(key_code: u16) -> Option<u16> {
    match key_code {
        0x33 => Some(VK_BACK),
        0x24 => Some(VK_RETURN),
        0x30 => Some(VK_TAB),
        0x35 => Some(VK_ESCAPE),
        0x75 => Some(VK_DELETE),
        0x7E => Some(VK_UP),
        0x7D => Some(VK_DOWN),
        0x7B => Some(VK_LEFT),
        0x7C => Some(VK_RIGHT),
        0x73 => Some(VK_HOME),
        0x77 => Some(VK_END),
        0x74 => Some(VK_PRIOR),
        0x79 => Some(VK_NEXT),
        _ => None,
    }
}

fn send_vk_with_mods(vk: u16, modifiers: u8) {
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
    unsafe {
        SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32);
    }
}

fn send_vk(vk: u16) {
    send_vk_with_mods(vk, 0);
}

fn send_unicode(ch: u16) {
    let inputs = [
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
    ];
    unsafe {
        SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32);
    }
}

struct WindowsCaptureHandle {
    os_display_id: u32,
    preferred_output_idx: u32,
    allow_ddagrab: bool,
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
    tx: FrameSender,
    proc: Option<FfmpegProcess>,
}

impl WindowsCaptureHandle {
    fn source_label(&self) -> String {
        match self.capture_source {
            WindowsCaptureSource::Ddagrab { output_idx } => {
                format!("DXGI ddagrab (output_idx={output_idx})")
            }
            WindowsCaptureSource::Gdigrab => "GDI gdigrab".to_string(),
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
        if !self.allow_ddagrab || is_screen_locked() {
            return;
        }
        if matches!(self.capture_source, WindowsCaptureSource::Gdigrab) {
            let mon_count = enumerate_monitors().len().max(1);
            if let Some(idx) = select_ddagrab_output_idx(
                &self.ffmpeg_path,
                self.preferred_output_idx,
                (self.src_rect.width, self.src_rect.height),
                mon_count,
            ) {
                self.preferred_output_idx = idx;
                self.capture_source = WindowsCaptureSource::Ddagrab { output_idx: idx };
                info!(
                    "Windows capture upgraded from GDI gdigrab back to DXGI ddagrab (output_idx={idx}, display_id={})",
                    self.os_display_id
                );
            }
        }
    }

    fn spawn_ffmpeg(&mut self, w: u32, h: u32) -> Result<FfmpegProcess> {
        self.out_w = w;
        self.out_h = h;
        self.viewport = compute_letterbox_viewport(self.src_rect.width, self.src_rect.height, w, h);
        let spec = self.build_spec(w, h);
        let lock_guard: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(is_screen_locked);
        FfmpegProcess::spawn_with_exit_guard(&spec, self.tx.clone(), Some(lock_guard))
    }

    /// Convert local client display coordinates `(x, y)` into Win32 normalized virtual desktop `[0..65535]`,
    /// accounting for letterbox/pillarbox padding and clamping strictly within this monitor's pixel bounds.
    fn map_to_win32_abs(&self, x: f64, y: f64) -> (i32, i32) {
        let vp = self.viewport;
        let rel_x = ((x - vp.pad_x as f64) / vp.content_w.max(1) as f64).clamp(0.0, 1.0);
        let rel_y = ((y - vp.pad_y as f64) / vp.content_h.max(1) as f64).clamp(0.0, 1.0);
        let max_dx = self.src_rect.width.saturating_sub(1) as f64;
        let max_dy = self.src_rect.height.saturating_sub(1) as f64;
        let px = self.src_rect.x as f64 + rel_x * max_dx;
        let py = self.src_rect.y as f64 + rel_y * max_dy;

        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) } as f64;
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) } as f64;
        let vw = (unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(2) - 1) as f64;
        let vh = (unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(2) - 1) as f64;

        let nx = (((px - vx) * 65535.0) / vw).clamp(0.0, 65535.0).round() as i32;
        let ny = (((py - vy) * 65535.0) / vh).clamp(0.0, 65535.0).round() as i32;
        (nx, ny)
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

impl CaptureHandle for WindowsCaptureHandle {
    fn display_id(&self) -> Option<u32> {
        (self.os_display_id != 0).then_some(self.os_display_id)
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        self.reconfigure(
            width,
            height,
            self.fps,
            self.bitrate_mbps,
            1,
            self.max_pixel_edge,
        )
    }

    fn set_paused(&mut self, paused: bool) -> Result<()> {
        if paused {
            if self.paused && self.proc.is_none() {
                return Ok(());
            }
            self.paused = true;
            if let Some(mut p) = self.proc.take() {
                p.stop();
            }
            info!(
                "Windows capture paused [{} display_id={} {}x{}] (FFmpeg stopped)",
                self.source_label(),
                self.os_display_id,
                self.out_w,
                self.out_h
            );
            return Ok(());
        }

        // Unpausing: skip work ONLY if already unpaused AND the child FFmpeg is still alive.
        // If FFmpeg exited during a Windows lock-screen grace window (`has_exited() == true`),
        // re-probe ddagrab and restart cleanly on unlock!
        if !self.paused && self.proc.as_ref().is_some_and(|p| !p.has_exited()) {
            return Ok(());
        }
        if is_screen_locked() {
            debug!(
                "Windows capture resume deferred while desktop is still locked (display_id={})",
                self.os_display_id
            );
            return Ok(());
        }
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        self.paused = false;
        self.refresh_monitor_geometry();
        self.maybe_upgrade_to_ddagrab();
        let (w, h) = (self.out_w, self.out_h);
        match self.spawn_ffmpeg(w, h) {
            Ok(p) => {
                self.proc = Some(p);
                info!(
                    "Windows capture resumed [{} display_id={} {}x{}] (FFmpeg restarted)",
                    self.source_label(),
                    self.os_display_id,
                    self.out_w,
                    self.out_h
                );
                Ok(())
            }
            Err(e) => {
                self.paused = true;
                Err(e)
            }
        }
    }

    fn set_show_cursor(&mut self, show_cursor: bool) -> Result<()> {
        if self.show_cursor == show_cursor
            && (self.paused || self.proc.as_ref().is_some_and(|p| !p.has_exited()))
        {
            return Ok(());
        }
        let prev = self.show_cursor;
        self.show_cursor = show_cursor;
        if self.paused {
            return Ok(());
        }
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        let (w, h) = (self.out_w, self.out_h);
        match self.spawn_ffmpeg(w, h) {
            Ok(p) => {
                self.proc = Some(p);
                Ok(())
            }
            Err(e) => {
                self.show_cursor = prev;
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
        if max_pixel_edge >= 320 {
            self.max_pixel_edge = max_pixel_edge;
        }
        let (w, h) = clamp_pixel_dimensions(width, height, self.max_pixel_edge);
        self.out_w = w;
        self.out_h = h;
        if fps > 0 {
            self.fps = fps;
        }
        if bitrate_mbps > 0 {
            self.bitrate_mbps = bitrate_mbps;
        }
        self.refresh_monitor_geometry();
        if self.paused {
            return Ok(());
        }
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        self.maybe_upgrade_to_ddagrab();
        self.proc = Some(self.spawn_ffmpeg(w, h)?);
        Ok(())
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()> {
        let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
        match *event {
            InputEvent::MouseDown {
                x,
                y,
                right_click,
                ..
            } => {
                let (nx, ny) = self.map_to_win32_abs(x, y);
                if right_click {
                    send_mouse_input(nx, ny, abs | MOUSEEVENTF_RIGHTDOWN, 0);
                    send_mouse_input(nx, ny, abs | MOUSEEVENTF_RIGHTUP, 0);
                } else {
                    send_mouse_input(nx, ny, abs | MOUSEEVENTF_LEFTDOWN, 0);
                }
            }
            InputEvent::MouseMoved { x, y } => {
                let (nx, ny) = self.map_to_win32_abs(x, y);
                send_mouse_input(nx, ny, abs, 0);
            }
            InputEvent::MouseDragged { x, y } => {
                let (nx, ny) = self.map_to_win32_abs(x, y);
                send_mouse_input(nx, ny, abs, 0);
            }
            InputEvent::MouseUp {
                x,
                y,
                double_click: _,
            } => {
                let (nx, ny) = self.map_to_win32_abs(x, y);
                send_mouse_input(nx, ny, abs | MOUSEEVENTF_LEFTUP, 0);
            }
            InputEvent::Scroll { dx, dy } => {
                if dy.is_finite() && dy != 0.0 {
                    let delta = (dy.clamp(-500.0, 500.0).round() as i32).saturating_mul(12);
                    send_mouse_input(0, 0, MOUSEEVENTF_WHEEL, delta as u32);
                }
                if dx.is_finite() && dx != 0.0 {
                    let delta = (dx.clamp(-500.0, 500.0).round() as i32).saturating_mul(12);
                    send_mouse_input(0, 0, MOUSEEVENTF_HWHEEL, delta as u32);
                }
            }
            InputEvent::KeySpecial { key_code } => {
                if let Some(vk) = map_special_key_to_vk(key_code) {
                    send_vk(vk);
                }
            }
            InputEvent::KeyUnicode { ch } => {
                send_unicode(ch);
            }
            InputEvent::KeyText { ref text } => {
                let mut units: Vec<u16> = text.encode_utf16().take(64).collect();
                if units.last().is_some_and(|&u| (0xD800..=0xDBFF).contains(&u)) {
                    units.pop();
                }
                for unit in units {
                    send_unicode(unit);
                }
            }
            InputEvent::KeyModified {
                key_code,
                ch,
                modifiers,
            } => {
                #[link(name = "user32")]
                extern "system" {
                    fn VkKeyScanW(ch: u16) -> i16;
                }
                if let Some(vk) = key_code.and_then(map_special_key_to_vk) {
                    send_vk_with_mods(vk, modifiers);
                } else if let Some(u) = ch {
                    let ascii = (u as u8).to_ascii_uppercase();
                    if u == 0x20 {
                        send_vk_with_mods(VK_SPACE, modifiers);
                    } else if u < 0x80 && (ascii.is_ascii_uppercase() || ascii.is_ascii_digit()) {
                        send_vk_with_mods(ascii as u16, modifiers);
                    } else {
                        let scan = unsafe { VkKeyScanW(u) };
                        if scan != -1 {
                            let vk = (scan & 0xFF) as u16;
                            let shift_flag = if (scan & 0x0100) != 0 {
                                KEY_MOD_SHIFT
                            } else {
                                0
                            };
                            send_vk_with_mods(vk, modifiers | shift_flag);
                        } else {
                            send_unicode(u);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn move_cursor_to_display(&self) -> Result<()> {
        let mut pt = POINT { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut pt) } != 0 {
            let inside = pt.x >= self.src_rect.x
                && pt.x < self.src_rect.x + self.src_rect.width as i32
                && pt.y >= self.src_rect.y
                && pt.y < self.src_rect.y + self.src_rect.height as i32;
            if inside {
                return Ok(());
            }
        }
        let (nx, ny) = self.map_to_win32_abs(self.out_w as f64 * 0.5, self.out_h as f64 * 0.5);
        send_mouse_input(
            nx,
            ny,
            MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE,
            0,
        );
        Ok(())
    }

    fn query_cursor(&self) -> Option<CursorState> {
        let mut pt = POINT { x: 0, y: 0 };
        let ok = unsafe { GetCursorPos(&mut pt) };
        if ok == 0 {
            return None;
        }
        let inside = pt.x >= self.src_rect.x
            && pt.x < self.src_rect.x + self.src_rect.width as i32
            && pt.y >= self.src_rect.y
            && pt.y < self.src_rect.y + self.src_rect.height as i32;
        if inside {
            let vp = self.viewport;
            let rel_x = (pt.x - self.src_rect.x) as f64
                / self.src_rect.width.saturating_sub(1).max(1) as f64;
            let rel_y = (pt.y - self.src_rect.y) as f64
                / self.src_rect.height.saturating_sub(1).max(1) as f64;
            let lx = (vp.pad_x as f64 + rel_x * vp.content_w.saturating_sub(1) as f64)
                .round()
                .clamp(0.0, self.out_w.saturating_sub(1) as f64) as u32;
            let ly = (vp.pad_y as f64 + rel_y * vp.content_h.saturating_sub(1) as f64)
                .round()
                .clamp(0.0, self.out_h.saturating_sub(1) as f64) as u32;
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
        self.paused = true;
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        self.tx.close();
    }

    fn backend_label(&self) -> Option<String> {
        let cap = match self.capture_source {
            WindowsCaptureSource::Ddagrab { .. } => "DXGI ddagrab",
            WindowsCaptureSource::Gdigrab => "GDI gdigrab",
        };
        Some(format!("{cap} / {}", self.encoder))
    }

    fn last_runtime_error(&self) -> Option<String> {
        self.proc.as_ref().and_then(|p| p.last_stderr())
    }

    fn save_screenshot_png(&self, dest: &std::path::Path) -> Result<()> {
        let mut cmd = std::process::Command::new(&self.ffmpeg_path);
        crate::proxy::strip_proxy_env_on_command(&mut cmd);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let status = cmd
            .args([
                "-y",
                "-loglevel",
                "error",
                "-f",
                "gdigrab",
                "-offset_x",
                &self.src_rect.x.to_string(),
                "-offset_y",
                &self.src_rect.y.to_string(),
                "-video_size",
                &format!("{}x{}", self.src_rect.width, self.src_rect.height),
                "-i",
                "desktop",
                "-frames:v",
                "1",
            ])
            .arg(dest)
            .stdin(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(anyhow::anyhow!("ffmpeg gdigrab 截屏失败: {status}"));
        }
        Ok(())
    }
}

impl Drop for WindowsCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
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
        crate::platform::PlatformCapabilities {
            hidpi: false,
            virtual_display: false,
            screen_lock_detection: true,
            live_abr_quality: false,
            true_capture_pause: true,
            accessibility_permission_required: false,
            accessibility_granted: true,
            screen_recording_permission_required: false,
            screen_recording_granted: true,
        }
    }

    fn lock_host_screen(&self) -> Result<()> {
        #[link(name = "user32")]
        extern "system" {
            fn LockWorkStation() -> i32;
        }
        if unsafe { LockWorkStation() } != 0 {
            Ok(())
        } else {
            Err(anyhow!("Windows LockWorkStation 调用失败"))
        }
    }

    fn main_display_id(&self) -> u32 {
        enumerate_monitors()
            .into_iter()
            .find(|m| m.is_primary)
            .map(|m| m.display_id)
            .unwrap_or(1)
    }

    fn display_bounds(&self, display_id: u32) -> Option<(i32, i32, u32, u32)> {
        enumerate_monitors()
            .into_iter()
            .find(|m| m.display_id == display_id)
            .map(|m| (m.rect.x, m.rect.y, m.rect.width, m.rect.height))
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

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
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
        let mut preferred_output_idx = mon_idx as u32;
        let viewport = compute_letterbox_viewport(src_rect.width, src_rect.height, out_w, out_h);
        let encoder = resolve_windows_encoder(&params.ffmpeg_path, &params.encoder);

        let start_paused = params.start_paused || is_screen_locked();
        let capture_source = if !allow_ddagrab {
            WindowsCaptureSource::Gdigrab
        } else if start_paused {
            // Defer DXGI probing until unlock/resume so a lock-screen reconnect never poisons
            // `capture_source` into a permanent `gdigrab` downgrade!
            WindowsCaptureSource::Gdigrab
        } else if let Some(idx) = select_ddagrab_output_idx(
            &params.ffmpeg_path,
            preferred_output_idx,
            (src_rect.width, src_rect.height),
            monitors.len(),
        ) {
            preferred_output_idx = idx;
            WindowsCaptureSource::Ddagrab { output_idx: idx }
        } else {
            info!(
                "Windows ddagrab unavailable for output_idx={}, falling back to gdigrab",
                preferred_output_idx
            );
            WindowsCaptureSource::Gdigrab
        };

        let (tx, rx) = if params.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(4)
        };
        let mut handle = WindowsCaptureHandle {
            os_display_id: chosen_mon.display_id,
            preferred_output_idx,
            allow_ddagrab,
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
                handle.source_label(),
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
            handle.proc = Some(handle.spawn_ffmpeg(out_w, out_h)?);
        }
        Ok((Box::new(handle), rx))
    }
}
