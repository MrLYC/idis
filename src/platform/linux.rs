use crate::config::CaptureRect;
use crate::platform::ffmpeg_capture::{
    compute_letterbox_viewport, ContentViewport, FfmpegPipelineSpec, FfmpegProcess,
};
use crate::platform::mdns::publish_mdns;
use crate::platform::touch_cursor::{
    TouchCursorAnchor, TOUCH_POSITION_TOLERANCE_PX, TOUCH_RESTORE_DELAY_MS,
};
use crate::platform::{
    bounded_frame_channel, clamp_pixel_dimensions, evaluate_linux_capture_env,
    evaluate_linux_firewall_state, latest_frame_channel, BonjourHandle, CaptureHandle,
    CaptureParams, CursorState, DisplayBackend, FrameReceiver, FrameSender, HostSystemInfo,
    LinuxCaptureEnvStatus, LinuxFirewallInboundStatus,
};
use crate::protocol::messages::{
    InputEvent, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_META, KEY_MOD_SHIFT,
};
use anyhow::Result;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::info;
use x11rb::connection::Connection;
use x11rb::protocol::randr::ConnectionExt as RandrExt;
use x11rb::protocol::xproto::{ConnectionExt as XprotoExt, Window};
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::rust_connection::RustConnection;

/// Native Linux backend:
/// - Pure-Rust `mdns-sd` Bonjour advertisement
/// - `ffmpeg` `x11grab` -> Baseline CAVLC intra-only H.264 Annex-B
/// - Pure-Rust `x11rb` (RandR + XTEST) for monitor geometry, cursor query, and touch/mouse/keyboard injection
const SPECIAL_KEY_TO_X11_KEYSYM: &[(u16, u32)] = &[
    (0x33, 0xFF08), // XK_BackSpace
    (0x24, 0xFF0D), // XK_Return
    (0x30, 0xFF09), // XK_Tab
    (0x35, 0xFF1B), // XK_Escape
    (0x75, 0xFFFF), // XK_Delete
    (0x7E, 0xFF52), // XK_Up
    (0x7D, 0xFF54), // XK_Down
    (0x7B, 0xFF51), // XK_Left
    (0x7C, 0xFF53), // XK_Right
    (0x73, 0xFF50), // XK_Home
    (0x77, 0xFF57), // XK_End
    (0x74, 0xFF55), // XK_Page_Up
    (0x79, 0xFF56), // XK_Page_Down
    (0x7A, 0xFFBE), // XK_F1
    (0x78, 0xFFBF), // XK_F2
    (0x63, 0xFFC0), // XK_F3
    (0x76, 0xFFC1), // XK_F4
    (0x60, 0xFFC2), // XK_F5
    (0x61, 0xFFC3), // XK_F6
    (0x62, 0xFFC4), // XK_F7
    (0x64, 0xFFC5), // XK_F8
    (0x65, 0xFFC6), // XK_F9
    (0x6D, 0xFFC7), // XK_F10
    (0x67, 0xFFC8), // XK_F11
    (0x6F, 0xFFC9), // XK_F12
];

fn map_special_key_to_x11_keysym(key_code: u16) -> Option<u32> {
    SPECIAL_KEY_TO_X11_KEYSYM
        .iter()
        .find_map(|&(kc, sym)| (kc == key_code).then_some(sym))
}

pub struct LinuxBackend;

impl LinuxBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

struct X11Handle {
    conn: RustConnection,
    screen_num: usize,
    root: Window,
    key_min: u8,
    keysyms_per_keycode: u8,
    keysyms: Vec<u32>,
}

impl X11Handle {
    fn connect() -> Option<Self> {
        let (conn, screen_num) = RustConnection::connect(None).ok()?;
        let setup = conn.setup();
        let root = setup.roots.get(screen_num)?.root;
        let key_min = setup.min_keycode;
        let key_max = setup.max_keycode;
        let count = key_max.saturating_sub(key_min).saturating_add(1);
        let (keysyms_per_keycode, keysyms) = conn
            .get_keyboard_mapping(key_min, count)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| (r.keysyms_per_keycode, r.keysyms))
            .unwrap_or((0, Vec::new()));
        Some(Self {
            conn,
            screen_num,
            root,
            key_min,
            keysyms_per_keycode,
            keysyms,
        })
    }

    fn list_monitors(&self) -> Vec<(u32, String, CaptureRect, bool)> {
        if let Ok(cookie) = self.conn.randr_get_monitors(self.root, true) {
            if let Ok(reply) = cookie.reply() {
                if !reply.monitors.is_empty() {
                    let has_primary = reply.monitors.iter().any(|m| m.primary);
                    return reply
                        .monitors
                        .iter()
                        .enumerate()
                        .map(|(idx, m)| {
                            let id = (idx as u32) + 1;
                            let name = format!("显示器 {}", idx + 1);
                            let rect = CaptureRect {
                                x: m.x as i32,
                                y: m.y as i32,
                                width: (m.width as u32 & !1).max(320),
                                height: (m.height as u32 & !1).max(240),
                            };
                            let is_primary = if has_primary { m.primary } else { idx == 0 };
                            (id, name, rect, is_primary)
                        })
                        .collect();
                }
            }
        }
        let s = self
            .conn
            .setup()
            .roots
            .get(self.screen_num)
            .unwrap_or(&self.conn.setup().roots[0]);
        vec![(
            1,
            "显示器 1".to_string(),
            CaptureRect {
                x: 0,
                y: 0,
                width: (s.width_in_pixels as u32 & !1).max(320),
                height: (s.height_in_pixels as u32 & !1).max(240),
            },
            true,
        )]
    }

    fn resolve_monitor_rect(&self, display_id: u32) -> CaptureRect {
        let monitors = self.list_monitors();
        if display_id == 0 {
            if let Some((_, _, r, _)) = monitors.iter().find(|m| m.3).or_else(|| monitors.first()) {
                return *r;
            }
        }
        if let Some((_, _, r, _)) = monitors.iter().find(|m| m.0 == display_id) {
            return *r;
        }
        monitors
            .first()
            .map(|m| m.2)
            .unwrap_or(CaptureRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            })
    }

    fn find_keycode_for_keysym(&self, target_sym: u32) -> Option<(u8, bool)> {
        if self.keysyms_per_keycode == 0 {
            return None;
        }
        let stride = self.keysyms_per_keycode as usize;
        for (i, chunk) in self.keysyms.chunks(stride).enumerate() {
            if chunk.first().copied() == Some(target_sym) {
                return Some((self.key_min.saturating_add(i as u8), false));
            }
            if chunk.get(1).copied() == Some(target_sym) {
                return Some((self.key_min.saturating_add(i as u8), true));
            }
        }
        None
    }

    fn move_pointer(&self, abs_x: i16, abs_y: i16) {
        let _ = self
            .conn
            .xtest_fake_input(6 /* MotionNotify */, 0, 0, self.root, abs_x, abs_y, 0);
        let _ = self.conn.flush();
    }

    fn button(&self, btn: u8, press: bool) {
        let ev_type = if press { 4 /* ButtonPress */ } else { 5 /* ButtonRelease */ };
        let _ = self.conn.xtest_fake_input(ev_type, btn, 0, self.root, 0, 0, 0);
        let _ = self.conn.flush();
    }

    fn tap_key_with_mods(&self, keycode: u8, shift: bool, modifiers: u8) {
        let mut mod_kcs: Vec<u8> = Vec::with_capacity(4);
        if (modifiers & KEY_MOD_CTRL) != 0 {
            if let Some((kc, _)) = self.find_keycode_for_keysym(0xFFE3 /* XK_Control_L */) {
                mod_kcs.push(kc);
            }
        }
        if (modifiers & KEY_MOD_ALT) != 0 {
            if let Some((kc, _)) = self.find_keycode_for_keysym(0xFFE9 /* XK_Alt_L */) {
                mod_kcs.push(kc);
            }
        }
        if (modifiers & KEY_MOD_META) != 0 {
            if let Some((kc, _)) = self.find_keycode_for_keysym(0xFFEB /* XK_Super_L */) {
                mod_kcs.push(kc);
            }
        }
        if shift || (modifiers & KEY_MOD_SHIFT) != 0 {
            if let Some((kc, _)) = self.find_keycode_for_keysym(0xFFE1 /* XK_Shift_L */) {
                mod_kcs.push(kc);
            }
        }
        for &mk in &mod_kcs {
            let _ = self.conn.xtest_fake_input(2 /* KeyPress */, mk, 0, self.root, 0, 0, 0);
        }
        let _ = self.conn.xtest_fake_input(2, keycode, 0, self.root, 0, 0, 0);
        let _ = self.conn.xtest_fake_input(3 /* KeyRelease */, keycode, 0, self.root, 0, 0, 0);
        for &mk in mod_kcs.iter().rev() {
            let _ = self.conn.xtest_fake_input(3, mk, 0, self.root, 0, 0, 0);
        }
        let _ = self.conn.flush();
    }

    fn tap_key(&self, keycode: u8, shift: bool) {
        self.tap_key_with_mods(keycode, shift, 0);
    }

    fn pointer_pos(&self) -> Option<(i32, i32)> {
        let rep = self.conn.query_pointer(self.root).ok()?.reply().ok()?;
        Some((rep.root_x as i32, rep.root_y as i32))
    }

    fn query_cursor(&self, rect: CaptureRect, out_w: u32, out_h: u32) -> Option<CursorState> {
        let (rx, ry) = self.pointer_pos()?;
        let inside = rx >= rect.x
            && rx < rect.x + rect.width as i32
            && ry >= rect.y
            && ry < rect.y + rect.height as i32;
        if inside {
            let vp = compute_letterbox_viewport(rect.width, rect.height, out_w, out_h);
            let lx = vp.pad_x
                + ((rx - rect.x) as f64 * vp.content_w.max(1) as f64 / rect.width.max(1) as f64)
                    .round() as u32;
            let ly = vp.pad_y
                + ((ry - rect.y) as f64 * vp.content_h.max(1) as f64 / rect.height.max(1) as f64)
                    .round() as u32;
            Some(CursorState {
                x: lx.min(out_w.saturating_sub(1)),
                y: ly.min(out_h.saturating_sub(1)),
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
}

struct LinuxCaptureHandle {
    x11: Option<Arc<Mutex<X11Handle>>>,
    touch_cursor: Arc<Mutex<TouchCursorAnchor>>,
    display_id: u32,
    src_rect: CaptureRect,
    out_w: u32,
    out_h: u32,
    max_pixel_edge: u32,
    fps: u32,
    bitrate_mbps: u32,
    encoder: String,
    ffmpeg_path: String,
    all_intra: bool,
    show_cursor: bool,
    display_env: String,
    tx: FrameSender,
    proc: Option<FfmpegProcess>,
}

impl LinuxCaptureHandle {
    fn build_spec(&self, w: u32, h: u32) -> FfmpegPipelineSpec {
        let input = format!("{}+{},{}", self.display_env, self.src_rect.x, self.src_rect.y);
        let vp: ContentViewport =
            compute_letterbox_viewport(self.src_rect.width, self.src_rect.height, w, h);
        FfmpegPipelineSpec {
            ffmpeg_path: self.ffmpeg_path.clone(),
            input_args: vec![
                "-f".to_string(),
                "x11grab".to_string(),
                "-draw_mouse".to_string(),
                if self.show_cursor { "1" } else { "0" }.to_string(),
                "-framerate".to_string(),
                self.fps.max(1).to_string(),
                "-video_size".to_string(),
                format!("{}x{}", self.src_rect.width, self.src_rect.height),
                "-i".to_string(),
                input,
            ],
            video_filter_prefix: None,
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

impl CaptureHandle for LinuxCaptureHandle {
    fn display_id(&self) -> Option<u32> {
        Some(self.display_id)
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        self.reconfigure(width, height, self.fps, self.bitrate_mbps, 1, self.max_pixel_edge)
    }

    fn set_show_cursor(&mut self, show_cursor: bool) -> Result<()> {
        if self.show_cursor == show_cursor && self.proc.is_some() {
            return Ok(());
        }
        let prev = self.show_cursor;
        self.show_cursor = show_cursor;
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        let spec = self.build_spec(self.out_w, self.out_h);
        match FfmpegProcess::spawn(&spec, self.tx.clone()) {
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
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        let spec = self.build_spec(w, h);
        self.proc = Some(FfmpegProcess::spawn(&spec, self.tx.clone())?);
        Ok(())
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()> {
        self.inject_input_with_sidecar_touch(event, false)
    }

    fn inject_input_with_sidecar_touch(&self, event: &InputEvent, sidecar_touch: bool) -> Result<()> {
        let Some(ref x11_mtx) = self.x11 else {
            return Ok(());
        };
        let Ok(x11) = x11_mtx.lock() else {
            return Ok(());
        };
        let mut preserve = if sidecar_touch {
            self.touch_cursor.lock().ok()
        } else {
            None
        };
        let injected = inject_x11_input(
            &x11,
            self.src_rect,
            self.out_w,
            self.out_h,
            event,
            preserve.as_deref_mut(),
        );
        let is_release = matches!(event, InputEvent::MouseUp { .. });
        if let Some(req) = injected.and_then(|pt| {
            if !is_release {
                return None;
            }
            preserve.and_then(|mut a| a.end_contact((pt.0, pt.1)))
        }) {
            drop(x11);
            schedule_x11_cursor_restore(x11_mtx.clone(), self.touch_cursor.clone(), req);
        }
        Ok(())
    }

    fn query_cursor(&self) -> Option<CursorState> {
        let x11 = self.x11.as_ref()?.lock().ok()?;
        x11.query_cursor(self.src_rect, self.out_w, self.out_h)
    }

    fn save_screenshot_png(&self, dest: &std::path::Path) -> Result<()> {
        capture_x11_rect_png(&self.ffmpeg_path, &self.display_env, self.src_rect, dest)
    }

    fn stop(&mut self) {
        if let Ok(mut a) = self.touch_cursor.lock() {
            a.cancel();
        }
        if let Some(mut p) = self.proc.take() {
            p.stop();
        }
        self.tx.close();
    }

    fn backend_label(&self) -> Option<String> {
        Some(format!("X11 x11grab / {}", self.encoder))
    }

    fn last_runtime_error(&self) -> Option<String> {
        self.proc.as_ref().and_then(|p| p.last_stderr())
    }
}

impl Drop for LinuxCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn capture_x11_rect_png(
    ffmpeg_path: &str,
    display_env: &str,
    rect: CaptureRect,
    dest: &std::path::Path,
) -> Result<()> {
    let input = format!("{display_env}+{},{}", rect.x, rect.y);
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
    let status = std::process::Command::new(bin)
        .stdin(std::process::Stdio::null())
        .args([
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-f",
            "x11grab",
            "-video_size",
            &format!("{}x{}", rect.width, rect.height),
            "-i",
            &input,
            "-frames:v",
            "1",
        ])
        .arg(&abs_dest)
        .status()?;
    if !status.success() {
        let _ = std::fs::remove_file(&abs_dest);
        return Err(anyhow::anyhow!("ffmpeg x11grab 截屏失败: {status}"));
    }
    if !std::fs::metadata(&abs_dest).is_ok_and(|m| m.len() > 0) {
        let _ = std::fs::remove_file(&abs_dest);
        return Err(anyhow::anyhow!("ffmpeg x11grab 未生成有效 PNG 文件"));
    }
    Ok(())
}

fn read_linux_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "LinuxHost".to_string())
}

fn read_linux_os_version() -> String {
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

fn read_linux_mem_bytes() -> u64 {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb_str) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb_str.parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
    }
    8 * 1024 * 1024 * 1024
}

impl DisplayBackend for LinuxBackend {
    fn capabilities(&self) -> crate::platform::PlatformCapabilities {
        crate::platform::PlatformCapabilities {
            hidpi: false,
            virtual_display: false,
            screen_lock_detection: false,
            live_abr_quality: false,
            true_capture_pause: false,
            accessibility_permission_required: false,
            accessibility_granted: true,
            screen_recording_permission_required: false,
            screen_recording_granted: true,
            secure_desktop_capture: false,
            can_send_sas: false,
            sidecar_touch: false,
        }
    }

    fn lock_host_screen(&self) -> Result<()> {
        if let Ok(st) = std::process::Command::new("loginctl")
            .arg("lock-session")
            .status()
        {
            if st.success() {
                return Ok(());
            }
        }
        if let Ok(st) = std::process::Command::new("xdg-screensaver")
            .arg("lock")
            .status()
        {
            if st.success() {
                return Ok(());
            }
        }
        Err(anyhow::anyhow!(
            "Linux 锁屏失败（未检测到可用的 loginctl 或 xdg-screensaver）"
        ))
    }

    fn main_display_id(&self) -> u32 {
        X11Handle::connect()
            .and_then(|x| {
                let mons = x.list_monitors();
                mons.iter()
                    .find(|m| m.3)
                    .or_else(|| mons.first())
                    .map(|m| m.0)
            })
            .unwrap_or(1)
    }

    fn display_bounds(&self, display_id: u32) -> Option<(i32, i32, u32, u32)> {
        let x = X11Handle::connect()?;
        let mons = x.list_monitors();
        let target = if display_id == 0 {
            mons.iter().find(|m| m.3).or_else(|| mons.first())
        } else {
            mons.iter().find(|m| m.0 == display_id)
        }?;
        Some((target.2.x, target.2.y, target.2.width, target.2.height))
    }

    fn list_additional_displays(&self) -> Vec<(u32, String, i32, i32, u32, u32)> {
        let Some(x) = X11Handle::connect() else {
            return Vec::new();
        };
        let mons = x.list_monitors();
        let main_id = mons
            .iter()
            .find(|m| m.3)
            .or_else(|| mons.first())
            .map(|m| m.0)
            .unwrap_or(1);
        mons.into_iter()
            .filter(|m| m.0 != main_id)
            .map(|(id, name, r, _)| (id, name, r.x, r.y, r.width, r.height))
            .collect()
    }

    fn save_display_screenshot_png(
        &self,
        display_id: u32,
        ffmpeg_path: &str,
        dest: &std::path::Path,
    ) -> Result<()> {
        let display_env = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".to_string());
        let rect = if let Some(x) = X11Handle::connect() {
            let mons = x.list_monitors();
            let target = if display_id == 0 {
                mons.iter().find(|m| m.3).or_else(|| mons.first())
            } else {
                mons.iter().find(|m| m.0 == display_id)
            };
            match target {
                Some(m) => m.2,
                None => {
                    return Err(anyhow::anyhow!(
                        "目标显示器（ID {display_id}）不存在或已断开"
                    ));
                }
            }
        } else if display_id == 0 || display_id == 1 {
            CaptureRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }
        } else {
            return Err(anyhow::anyhow!(
                "无法连接 X11 查询显示器（ID {display_id}）"
            ));
        };
        capture_x11_rect_png(ffmpeg_path, &display_env, rect, dest)
    }

    fn host_system_info(&self, override_host_name: &str) -> HostSystemInfo {
        let host_name = if override_host_name.is_empty() {
            read_linux_hostname()
        } else {
            override_host_name.to_string()
        };
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(4);
        HostSystemInfo {
            user_name: std::env::var("USER").unwrap_or_else(|_| "user".to_string()),
            host_name,
            os_version: read_linux_os_version(),
            physical_memory: read_linux_mem_bytes(),
            cpu_count,
        }
    }

    fn publish_bonjour(
        &self,
        service_name: &str,
        telemetry_port: u16,
        data_port: u16,
    ) -> Result<Box<dyn BonjourHandle>> {
        let host = read_linux_hostname();
        publish_mdns(service_name, &host, telemetry_port, data_port)
    }

    fn linux_firewall_inbound_status(
        &self,
        port_min: u16,
        port_max: u16,
    ) -> LinuxFirewallInboundStatus {
        query_linux_firewall_inbound_status(port_min, port_max)
    }

    fn linux_capture_env_status(&self, ffmpeg_path: &str) -> LinuxCaptureEnvStatus {
        query_linux_capture_env_status(ffmpeg_path)
    }

    fn list_physical_monitors(&self) -> Vec<crate::platform::PhysicalMonitorInfo> {
        let Ok(out) = std::process::Command::new("ddcutil")
            .args(["detect", "--brief"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut mons = Vec::new();
        let mut cur_disp: Option<u32> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Display ") {
                cur_disp = rest.trim().parse::<u32>().ok();
            } else if let Some(disp) = cur_disp {
                if let Some(model) = trimmed.strip_prefix("Model:") {
                    let name = model.trim().to_string();
                    mons.push(crate::platform::PhysicalMonitorInfo {
                        index: disp,
                        id: format!("ddcutil:{disp}"),
                        name: if name.is_empty() {
                            format!("Display {disp}")
                        } else {
                            name
                        },
                        ddc_supported: true,
                        current_input: None,
                        current_input_label: "未知".to_string(),
                    });
                    cur_disp = None;
                }
            }
        }
        mons
    }

    fn set_monitor_input(&self, monitor_match: &str, input_code: u8) -> Result<String> {
        let mons = self.list_physical_monitors();
        let needle = monitor_match.trim().to_ascii_lowercase();
        let target = mons.iter().find(|m| {
            needle.is_empty()
                || m.name.to_ascii_lowercase().contains(&needle)
                || m.id.to_ascii_lowercase().contains(&needle)
        });
        let disp = target.map(|m| m.index).unwrap_or(1);
        let disp_s = disp.to_string();
        let val_s = format!("0x{input_code:02x}");
        let out = std::process::Command::new("ddcutil")
            .args(["--display", &disp_s, "setvcp", "60", &val_s])
            .output()
            .map_err(|_| anyhow::anyhow!("未找到 ddcutil，无法在 Linux 上执行本机 DDC/CI 切源"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow::anyhow!("ddcutil 切源失败: {err}"));
        }
        Ok(target
            .map(|m| m.name.clone())
            .unwrap_or_else(|| format!("Display {disp}")))
    }

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
        let x11 = X11Handle::connect();
        let src_rect = if let Some(r) = params.capture_rect {
            r
        } else if let Some(ref x) = x11 {
            x.resolve_monitor_rect(params.display_id)
        } else {
            crate::log_events::emit(crate::log_events::LogEvent::LinuxX11Unavailable);
            CaptureRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }
        };

        let (out_w, out_h) = clamp_pixel_dimensions(params.width, params.height, params.max_pixel_edge);
        let display_env = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".to_string());
        info!(
            "Linux X11 capture source: DISPLAY={display_env} rect=({},{} {}x{}) -> output={}x{}",
            src_rect.x, src_rect.y, src_rect.width, src_rect.height, out_w, out_h
        );

        let (tx, rx) = if params.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(4)
        };
        let encoder = if params.encoder.trim().is_empty()
            || params.encoder.eq_ignore_ascii_case("auto")
        {
            "libx264".to_string()
        } else {
            params.encoder.clone()
        };
        let resolved_display_id = if params.display_id != 0 {
            params.display_id
        } else if let Some(ref x) = x11 {
            let mons = x.list_monitors();
            mons.iter()
                .find(|m| m.3)
                .or_else(|| mons.first())
                .map(|m| m.0)
                .unwrap_or(1)
        } else {
            1
        };
        let mut handle = LinuxCaptureHandle {
            x11: x11.map(|c| Arc::new(Mutex::new(c))),
            touch_cursor: Arc::new(Mutex::new(TouchCursorAnchor::default())),
            display_id: resolved_display_id,
            src_rect,
            out_w,
            out_h,
            max_pixel_edge: params.max_pixel_edge,
            fps: params.fps,
            bitrate_mbps: params.bitrate_mbps,
            encoder,
            ffmpeg_path: params.ffmpeg_path.clone(),
            all_intra: params.all_intra,
            show_cursor: params.show_cursor,
            display_env,
            tx: tx.clone(),
            proc: None,
        };
        let spec = handle.build_spec(out_w, out_h);
        handle.proc = Some(FfmpegProcess::spawn(&spec, tx)?);
        Ok((Box::new(handle), rx))
    }
}

fn map_x11_point(src_rect: CaptureRect, out_w: u32, out_h: u32, x: f64, y: f64) -> (i16, i16) {
    let vp = compute_letterbox_viewport(src_rect.width, src_rect.height, out_w, out_h);
    let rel_x = ((x - vp.pad_x as f64) / vp.content_w.max(1) as f64).clamp(0.0, 1.0);
    let rel_y = ((y - vp.pad_y as f64) / vp.content_h.max(1) as f64).clamp(0.0, 1.0);
    let max_dx = src_rect.width.saturating_sub(1) as f64;
    let max_dy = src_rect.height.saturating_sub(1) as f64;
    let sx = src_rect.x as f64 + rel_x * max_dx;
    let sy = src_rect.y as f64 + rel_y * max_dy;
    let min_x = src_rect.x as f64;
    let max_x = (src_rect.x + src_rect.width.saturating_sub(1) as i32) as f64;
    let min_y = src_rect.y as f64;
    let max_y = (src_rect.y + src_rect.height.saturating_sub(1) as i32) as f64;
    (
        sx.clamp(min_x, max_x).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16,
        sy.clamp(min_y, max_y).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16,
    )
}

fn inject_x11_mouse(
    x11: &X11Handle,
    src_rect: CaptureRect,
    out_w: u32,
    out_h: u32,
    event: &InputEvent,
    mut anchor: Option<&mut TouchCursorAnchor>,
) -> Option<(i32, i32)> {
    let pt = match *event {
        InputEvent::MouseDown { x, y, right_click, .. } => {
            let (ax, ay) = map_x11_point(src_rect, out_w, out_h, x, y);
            if let Some(a) = anchor.as_deref_mut() {
                let _ = a.begin_contact(x11.pointer_pos());
            }
            x11.move_pointer(ax, ay);
            if right_click {
                x11.button(3, true);
                x11.button(3, false);
            } else {
                x11.button(1, true);
            }
            Some((ax as i32, ay as i32))
        }
        InputEvent::MouseDragged { x, y } | InputEvent::MouseUp { x, y, .. } => {
            let (ax, ay) = map_x11_point(src_rect, out_w, out_h, x, y);
            x11.move_pointer(ax, ay);
            if matches!(event, InputEvent::MouseUp { .. }) {
                x11.button(1, false);
            }
            Some((ax as i32, ay as i32))
        }
        _ => None,
    };
    if let (Some(a), Some(pt)) = (anchor, pt) {
        a.note_injected(pt);
    }
    pt
}

fn inject_x11_key(x11: &X11Handle, event: &InputEvent) {
    match *event {
        InputEvent::KeySpecial { key_code } => {
            if let Some(sym) = map_special_key_to_x11_keysym(key_code) {
                if let Some((kc, sh)) = x11.find_keycode_for_keysym(sym) {
                    x11.tap_key(kc, sh);
                }
            }
        }
        InputEvent::KeyUnicode { ch } => {
            let sym = if ch < 0x100 { ch as u32 } else { 0x0100_0000 | (ch as u32) };
            if let Some((kc, sh)) = x11.find_keycode_for_keysym(sym) {
                x11.tap_key(kc, sh);
            }
        }
        InputEvent::KeyText { ref text } => {
            for ch in text.chars().take(64) {
                let cp = ch as u32;
                let sym = if cp < 0x100 { cp } else { 0x0100_0000 | cp };
                if let Some((kc, sh)) = x11.find_keycode_for_keysym(sym) {
                    x11.tap_key(kc, sh);
                }
            }
        }
        InputEvent::KeyModified { key_code, ch, modifiers } => {
            let sym = key_code.and_then(map_special_key_to_x11_keysym).or_else(|| {
                ch.map(|c| {
                    let low = if c < 0x80 { (c as u8).to_ascii_lowercase() as u32 } else { c as u32 };
                    if low < 0x100 { low } else { 0x0100_0000 | low }
                })
            });
            if let Some(sym) = sym {
                if let Some((kc, sh)) = x11.find_keycode_for_keysym(sym) {
                    x11.tap_key_with_mods(kc, sh, modifiers);
                }
            }
        }
        _ => {}
    }
}

fn inject_x11_input(
    x11: &X11Handle,
    src_rect: CaptureRect,
    out_w: u32,
    out_h: u32,
    event: &InputEvent,
    anchor: Option<&mut TouchCursorAnchor>,
) -> Option<(i32, i32)> {
    if let Some(pt) = inject_x11_mouse(x11, src_rect, out_w, out_h, event, anchor) {
        return Some(pt);
    }
    match *event {
        InputEvent::MouseMoved { x, y } => {
            let (ax, ay) = map_x11_point(src_rect, out_w, out_h, x, y);
            x11.move_pointer(ax, ay);
        }
        InputEvent::Scroll { dx, dy } => {
            if dy > 0.0 {
                x11.button(4, true);
                x11.button(4, false);
            } else if dy < 0.0 {
                x11.button(5, true);
                x11.button(5, false);
            }
            if dx > 0.0 {
                x11.button(6, true);
                x11.button(6, false);
            } else if dx < 0.0 {
                x11.button(7, true);
                x11.button(7, false);
            }
        }
        _ => inject_x11_key(x11, event),
    }
    None
}

fn schedule_x11_cursor_restore(
    x11: Arc<Mutex<X11Handle>>,
    anchor: Arc<Mutex<TouchCursorAnchor>>,
    req: crate::platform::touch_cursor::TouchRestorePoint,
) {
    let _ = std::thread::Builder::new()
        .name("linux-touch-cursor-restore".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            std::thread::sleep(Duration::from_millis(TOUCH_RESTORE_DELAY_MS));
            let live = x11.lock().ok().and_then(|x| x.pointer_pos());
            let restored = anchor.lock().ok().and_then(|mut a| {
                a.take_restore_if_unchanged(live, req.generation, TOUCH_POSITION_TOLERANCE_PX)
            });
            if let Some((rx, ry)) = restored {
                if let (Ok(rx16), Ok(ry16)) = (i16::try_from(rx), i16::try_from(ry)) {
                    if let Ok(x11) = x11.lock() {
                        x11.move_pointer(rx16, ry16);
                    }
                }
            }
        });
}

fn is_executable_in_path(bin: &str) -> bool {
    let trimmed = bin.trim();
    let target = if trimmed.is_empty() { "ffmpeg" } else { trimmed };
    let path = Path::new(target);
    if target.contains('/') {
        return path.is_file();
    }
    let Some(path_env) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_env).any(|dir| dir.join(target).is_file())
}

fn query_linux_firewall_inbound_status(port_min: u16, port_max: u16) -> LinuxFirewallInboundStatus {
    type CacheSlot = Option<(std::time::Instant, u16, u16, LinuxFirewallInboundStatus)>;
    static CACHE: std::sync::OnceLock<Mutex<CacheSlot>> = std::sync::OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((ts, min_p, max_p, status)) = *g {
            if min_p == port_min
                && max_p == port_max
                && ts.elapsed() < std::time::Duration::from_secs(30)
            {
                return status;
            }
        }
    }
    let ufw_conf = std::fs::read_to_string("/etc/ufw/ufw.conf").ok();
    let default_ufw = std::fs::read_to_string("/etc/default/ufw").ok();
    let ufw_rules = std::fs::read_to_string("/etc/ufw/user.rules").ok();
    let firewalld_running = Path::new("/run/firewalld/firewalld.pid").exists()
        || Path::new("/var/run/firewalld/firewalld.pid").exists();
    let status = evaluate_linux_firewall_state(
        ufw_conf.as_deref(),
        default_ufw.as_deref(),
        ufw_rules.as_deref(),
        firewalld_running,
        port_min,
        port_max,
    );
    if let Ok(mut g) = lock.lock() {
        *g = Some((std::time::Instant::now(), port_min, port_max, status));
    }
    status
}

fn query_linux_capture_env_status(ffmpeg_path: &str) -> LinuxCaptureEnvStatus {
    type CacheSlot = Option<(std::time::Instant, String, LinuxCaptureEnvStatus)>;
    static CACHE: std::sync::OnceLock<Mutex<CacheSlot>> = std::sync::OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((ts, ref cached_path, status)) = *g {
            if cached_path == ffmpeg_path && ts.elapsed() < std::time::Duration::from_secs(30) {
                return status;
            }
        }
    }
    let display = std::env::var("DISPLAY").ok();
    let xdg_type = std::env::var("XDG_SESSION_TYPE").ok();
    let wl_display = std::env::var("WAYLAND_DISPLAY").ok();
    let status = evaluate_linux_capture_env(
        is_executable_in_path(ffmpeg_path),
        display.as_deref(),
        xdg_type.as_deref(),
        wl_display.as_deref(),
    );
    if let Ok(mut g) = lock.lock() {
        *g = Some((std::time::Instant::now(), ffmpeg_path.to_string(), status));
    }
    status
}
