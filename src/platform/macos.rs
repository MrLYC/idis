use crate::config::CaptureMode;
use crate::platform::{
    bounded_frame_channel, latest_frame_channel, BonjourHandle, CaptureHandle, CaptureParams,
    CursorState,
    DisplayBackend, EncodedFrame, FrameReceiver, FrameSender, HostSystemInfo,
    StandaloneVirtualDisplayHandle,
};
use crate::protocol::messages::InputEvent;
use anyhow::{anyhow, Result};
use std::ffi::{c_char, c_void, CStr, CString};

type FrameCallback = extern "C" fn(
    ctx: *mut c_void,
    width: u32,
    height: u32,
    bytes_per_row: u32,
    is_keyframe: i32,
    data: *const u8,
    len: usize,
);

type DiagCallback = extern "C" fn(event: *const c_char, detail: *const c_char);

extern "C" fn diag_trampoline(event: *const c_char, detail: *const c_char) {
    if event.is_null() {
        return;
    }
    let ev = unsafe { CStr::from_ptr(event) }.to_string_lossy();
    let msg = if detail.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(detail) }
            .to_string_lossy()
            .into_owned()
    };
    let code = crate::log_events::LogCode::from_macos_trace_event(&ev);
    if let Some(c) = code {
        tracing::debug!("[{}] [macos] {ev}: {msg}", c.as_str());
        crate::debug_trace::record(
            "macos",
            &ev,
            serde_json::json!({ "event_id": c.as_str(), "detail": msg }),
        );
    } else {
        tracing::debug!("[macos] {ev}: {msg}");
        crate::debug_trace::record("macos", &ev, serde_json::json!({ "detail": msg }));
    }
}

/// Enable native macOS Objective-C bridge diagnostics into `debug_trace` when `--debug` is active.
pub fn enable_native_diagnostics() {
    unsafe {
        id_macos_set_diag_callback(Some(diag_trampoline));
    }
}

#[repr(C)]
struct CHostInfo {
    user_name: [c_char; 128],
    host_name: [c_char; 256],
    os_version: [c_char; 256],
    physical_memory: u64,
    cpu_count: u64,
}

extern "C" {
    fn id_macos_set_diag_callback(cb: Option<DiagCallback>);
    fn id_macos_get_host_info(out: *mut CHostInfo);

    fn id_macos_bonjour_start(
        service_name: *const c_char,
        telemetry_port: u16,
        data_port: u16,
    ) -> *mut c_void;
    fn id_macos_bonjour_stop(handle: *mut c_void);

    fn id_macos_capture_start(
        use_virtual_display: i32,
        display_id: u32,
        width: u32,
        height: u32,
        hidpi: u32,
        max_pixel_edge: u32,
        fps: u32,
        bitrate_mbps: u32,
        show_cursor: i32,
        all_intra: i32,
        display_serial: u32,
        display_name: *const c_char,
        cb: FrameCallback,
        ctx: *mut c_void,
    ) -> *mut c_void;
    fn id_macos_capture_resize(handle: *mut c_void, width: u32, height: u32) -> i32;
    fn id_macos_capture_reconfigure(
        handle: *mut c_void,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_mbps: u32,
        hidpi: u32,
        max_pixel_edge: u32,
    ) -> i32;
    fn id_macos_capture_update_stream_quality(
        handle: *mut c_void,
        fps: u32,
        bitrate_mbps: u32,
        max_pixel_edge: u32,
    ) -> i32;
    fn id_macos_capture_request_keyframe(handle: *mut c_void);
    fn id_macos_capture_set_paused(handle: *mut c_void, paused: i32) -> i32;
    fn id_macos_capture_set_low_power(handle: *mut c_void, enabled: i32) -> i32;
    fn id_macos_capture_set_show_cursor(handle: *mut c_void, show_cursor: i32) -> i32;
    fn id_macos_capture_stop(handle: *mut c_void);
    fn id_macos_capture_size(handle: *mut c_void, out_w: *mut u32, out_h: *mut u32);

    fn id_macos_capture_start_window(
        window_id: u32,
        width: u32,
        height: u32,
        hidpi: u32,
        max_pixel_edge: u32,
        fps: u32,
        bitrate_mbps: u32,
        show_cursor: i32,
        all_intra: i32,
        window_name: *const c_char,
        cb: FrameCallback,
        ctx: *mut c_void,
    ) -> *mut c_void;
    fn id_macos_list_shareable_windows() -> *mut c_char;
    fn id_macos_get_shareable_window(window_id: u32) -> *mut c_char;
    fn id_macos_activate_window(window_id: u32, target_display_id: u32) -> i32;
    fn id_macos_clipboard_read() -> *mut c_char;
    fn id_macos_clipboard_write(utf8: *const u8, len: usize) -> i32;
    fn id_macos_move_cursor_to_display(handle: *mut c_void, sidecar_touch: i32) -> i32;
    fn id_macos_set_sidecar_touch_enabled(enabled: i32);
    fn id_macos_set_sidecar_tap_active(active: i32);
    fn id_macos_sidecar_tap_ready() -> i32;
    fn id_macos_restore_sidecar_cursor();
    fn id_macos_finish_sidecar_hotkey();
    fn id_macos_inject_mouse(
        handle: *mut c_void,
        video_w: u32,
        video_h: u32,
        kind: i32,
        x: f64,
        y: f64,
        sidecar_touch: i32,
    );
    fn id_macos_inject_scroll(handle: *mut c_void, dx: f64, dy: f64, sidecar_touch: i32);
    fn id_macos_inject_key_code(key_code: u16);
    fn id_macos_inject_key_code_mods(key_code: u16, mods: u8);
    fn id_macos_inject_unicode(ch: u16);
    fn id_macos_inject_unicode_mods(ch: u16, mods: u8);
    fn id_macos_inject_text(units: *const u16, len: usize);
    fn id_macos_is_accessibility_trusted() -> i32;
    fn id_macos_is_screen_capture_granted() -> i32;
    fn id_macos_probe_screen_capture_permission() -> i32;
    fn id_macos_request_permission(kind: i32) -> i32;
    fn id_macos_is_screen_locked() -> i32;
    fn id_macos_lock_screen() -> i32;
    fn id_macos_pump_main_runloop();
    fn id_macos_reclaim_idle_memory();
    fn id_macos_power_status(
        out_source: *mut i32,
        out_has_battery: *mut i32,
        out_is_charging: *mut i32,
        out_percent: *mut i32,
    ) -> i32;
    fn id_macos_power_source_watch_start(cb: extern "C" fn()) -> i32;
    fn id_macos_annotation_set_host_cb(cb: extern "C" fn(u32, i32, f32, f32)) -> i32;
    fn id_macos_annotation_update(display_id: u32, json_utf8: *const c_char);
    fn id_macos_annotation_clear_all();
    fn id_macos_host_hud_update(display_id: u32, json_utf8: *const c_char);
    fn id_macos_host_hud_clear_all();
    fn id_macos_global_hotkey_set_cb(cb: extern "C" fn(i32, u32)) -> i32;
    fn id_macos_global_hotkey_set_bindings(
        slots: *const i32,
        vks: *const i32,
        mods: *const u8,
        count: i32,
    );
    fn id_macos_ddc_list_monitors(out_json: *mut c_char, out_cap: i32) -> i32;
    fn id_macos_ddc_set_input(
        monitor_match: *const c_char,
        vcp_value: u8,
        out_msg: *mut c_char,
        out_cap: i32,
    ) -> i32;
    fn id_macos_register_display_wake_callback(cb: extern "C" fn());
    fn id_macos_process_resources(out_rss_bytes: *mut u64, out_threads: *mut u64) -> i32;
    fn id_macos_resolve_iface_ip(
        iface_name: *const c_char,
        out_addr: *mut u8,
        out_is_v6: *mut i32,
    ) -> i32;
    fn id_macos_query_cursor(
        handle: *mut c_void,
        video_w: u32,
        video_h: u32,
        out_x: *mut u32,
        out_y: *mut u32,
        out_visible: *mut i32,
    ) -> i32;
    fn id_macos_cursor_png(
        handle: *mut c_void,
        video_w: u32,
        video_h: u32,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;
    fn id_macos_cursor_png_if_changed(
        handle: *mut c_void,
        video_w: u32,
        video_h: u32,
        in_out_hash: *mut u64,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;
    fn id_macos_capture_screenshot_png(
        handle: *mut c_void,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;
    fn id_macos_display_screenshot_png(
        display_id: u32,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;
    fn id_macos_free_bytes(ptr: *mut u8);
    fn id_macos_helper_set_display_mode(
        display_id: u32,
        logical_w: u32,
        logical_h: u32,
        pixel_w: u32,
        pixel_h: u32,
    ) -> i32;
    fn id_macos_capture_display_id(handle: *mut c_void) -> u32;
    fn id_macos_capture_display_bounds(
        handle: *mut c_void,
        out_x: *mut i32,
        out_y: *mut i32,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> i32;
    fn id_macos_main_display_id() -> u32;
    fn id_macos_list_online_displays(out_ids: *mut u32, max_count: u32) -> u32;
    fn id_macos_display_bounds(
        display_id: u32,
        out_x: *mut i32,
        out_y: *mut i32,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> i32;
    fn id_macos_virtual_display_create(
        name: *const c_char,
        width: u32,
        height: u32,
        serial_num: u32,
    ) -> *mut c_void;
    fn id_macos_virtual_display_id(handle: *mut c_void) -> u32;
    fn id_macos_virtual_display_destroy(handle: *mut c_void);
}

/// Internal subprocess entrypoint invoked by `macos/bridge.m` to set a virtual display's exact
/// HiDPI mode from a fresh process (bypassing CoreGraphics's creator-process mode cache quirk).
pub fn run_set_display_mode_helper(
    display_id: u32,
    logical_w: u32,
    logical_h: u32,
    pixel_w: u32,
    pixel_h: u32,
) -> i32 {
    unsafe { id_macos_helper_set_display_mode(display_id, logical_w, logical_h, pixel_w, pixel_h) }
}

static AX_TRUST_CACHE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AX_TRUST_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn ax_monotonic_ms() -> u64 {
    let origin = AX_TRUST_EPOCH.get_or_init(std::time::Instant::now);
    origin.elapsed().as_millis().min(u64::MAX as u128 >> 2) as u64 + 1
}

fn invalidate_accessibility_cache() {
    AX_TRUST_CACHE.store(0, std::sync::atomic::Ordering::Release);
}

/// Returns `true` if macOS Accessibility permission (`AXIsProcessTrusted`) is granted for this process.
/// Cached for 1.5s to avoid per-event TCC XPC overhead on 60-120Hz mouse injection hot paths.
pub fn is_accessibility_trusted() -> bool {
    let now_ms = ax_monotonic_ms();
    let packed = AX_TRUST_CACHE.load(std::sync::atomic::Ordering::Acquire);
    let cached_ms = packed >> 1;
    if cached_ms != 0 && now_ms.saturating_sub(cached_ms) < 1500 {
        return (packed & 1) != 0;
    }
    let trusted = unsafe { id_macos_is_accessibility_trusted() != 0 };
    AX_TRUST_CACHE.store(
        (now_ms << 1) | u64::from(trusted),
        std::sync::atomic::Ordering::Release,
    );
    trusted
}

/// Sample macOS process resident memory (RSS) and Mach thread count in-process without forking `ps`.
pub fn sample_process_resources() -> (Option<u64>, Option<u64>) {
    let mut rss: u64 = 0;
    let mut threads: u64 = 0;
    let ok = unsafe { id_macos_process_resources(&mut rss, &mut threads) };
    if ok == 0 {
        return (None, None);
    }
    (
        (rss > 0).then_some(rss),
        (threads > 0).then_some(threads),
    )
}

/// Returns `true` while the macOS console session is locked (`CGSSessionScreenIsLocked`).
pub fn is_screen_locked() -> bool {
    unsafe { id_macos_is_screen_locked() != 0 }
}

/// Non-blocking pump of the macOS main `CFRunLoop` so CoreGraphics refreshes its cached
/// display bounds & display modes across virtual display reconnects/recreates.
pub fn pump_main_runloop() {
    unsafe { id_macos_pump_main_runloop() };
}

pub fn reclaim_idle_memory() {
    unsafe { id_macos_reclaim_idle_memory() };
}

pub fn query_power_status() -> crate::platform::HostPowerStatus {
    let mut source_code: i32 = 0;
    let mut has_battery: i32 = 0;
    let mut is_charging: i32 = 0;
    let mut percent: i32 = -1;
    let ok = unsafe {
        id_macos_power_status(
            &mut source_code,
            &mut has_battery,
            &mut is_charging,
            &mut percent,
        )
    };
    if ok == 0 {
        return crate::platform::HostPowerStatus::unsupported();
    }
    let source = match source_code {
        1 => crate::platform::PowerSourceKind::AcPower,
        2 => crate::platform::PowerSourceKind::Battery,
        _ => crate::platform::PowerSourceKind::Unknown,
    };
    crate::platform::HostPowerStatus {
        supported: true,
        has_battery: has_battery != 0,
        source,
        is_charging: is_charging != 0,
        battery_percent: if (0..=100).contains(&percent) {
            Some(percent as u8)
        } else {
            None
        },
    }
}

/// Resolve a macOS network interface name (e.g. `lo0`, `en0`, `utun4`) to its IP address via `getifaddrs`.
pub fn resolve_interface_ip_native(iface: &str) -> Option<std::net::IpAddr> {
    let c_name = CString::new(iface).ok()?;
    let mut buf = [0u8; 16];
    let mut is_v6 = 0i32;
    let ok = unsafe { id_macos_resolve_iface_ip(c_name.as_ptr(), buf.as_mut_ptr(), &mut is_v6) };
    if ok == 0 {
        return None;
    }
    if is_v6 != 0 {
        Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(buf)))
    } else {
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            buf[0], buf[1], buf[2], buf[3],
        )))
    }
}

extern "C" fn frame_trampoline(
    ctx: *mut c_void,
    width: u32,
    height: u32,
    bytes_per_row: u32,
    is_keyframe: i32,
    data: *const u8,
    len: usize,
) {
    if ctx.is_null() {
        return;
    }
    if data.is_null() && len == 0 && is_keyframe < 0 {
        // Terminal end-of-stream sentinel from macOS bridge (e.g. shared window closed):
        // close FrameSender so Rust custom capture thread wakes with Disconnected & notifies viewers.
        let tx = unsafe { &*(ctx as *const FrameSender) };
        tx.close();
        return;
    }
    if data.is_null() || len == 0 {
        return;
    }
    let tx = unsafe { &*(ctx as *const FrameSender) };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    let _ = tx.send_latest(EncodedFrame {
        width,
        height,
        bytes_per_row,
        annex_b: slice.to_vec(),
        is_keyframe: is_keyframe != 0,
    });
}

fn cbuf_to_string(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

pub struct MacOsBackend;

impl MacOsBackend {
    pub fn new() -> Self {
        // Run one non-blocking ScreenCaptureKit permission probe at startup so Web Admin
        // immediately knows whether Screen Recording permission is granted without any
        // `CGPreflightScreenCaptureAccess()` false-negatives.
        std::thread::spawn(|| {
            let granted = unsafe { id_macos_probe_screen_capture_permission() } != 0;
            if !granted {
                crate::log_events::emit(crate::log_events::LogEvent::ScreenRecordingDenied);
            }
        });
        Self
    }
}

impl Default for MacOsBackend {
    fn default() -> Self {
        Self::new()
    }
}

struct MacBonjourHandle {
    ptr: *mut c_void,
}

unsafe impl Send for MacBonjourHandle {}

impl BonjourHandle for MacBonjourHandle {
    fn stop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { id_macos_bonjour_stop(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

impl Drop for MacBonjourHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct MacCaptureHandle {
    ptr: *mut c_void,
    tx_box: *mut FrameSender,
    is_window_capture: bool,
}

unsafe impl Send for MacCaptureHandle {}

struct MacStandaloneVirtualDisplay {
    ptr: *mut c_void,
    display_id: u32,
}

unsafe impl Send for MacStandaloneVirtualDisplay {}

impl StandaloneVirtualDisplayHandle for MacStandaloneVirtualDisplay {
    fn display_id(&self) -> u32 {
        self.display_id
    }

    fn stop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { id_macos_virtual_display_destroy(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

impl Drop for MacStandaloneVirtualDisplay {
    fn drop(&mut self) {
        self.stop();
    }
}

impl CaptureHandle for MacCaptureHandle {
    fn display_id(&self) -> Option<u32> {
        if self.ptr.is_null() {
            return None;
        }
        let id = unsafe { id_macos_capture_display_id(self.ptr) };
        if id != 0 {
            Some(id)
        } else {
            None
        }
    }

    fn display_bounds(&self) -> Option<(i32, i32, u32, u32)> {
        if self.ptr.is_null() {
            return None;
        }
        let (mut x, mut y, mut w, mut h) = (0i32, 0i32, 0u32, 0u32);
        let ok = unsafe { id_macos_capture_display_bounds(self.ptr, &mut x, &mut y, &mut w, &mut h) };
        (ok != 0 && w > 0 && h > 0).then_some((x, y, w, h))
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        if self.ptr.is_null() {
            return Err(anyhow!("capture handle already stopped"));
        }
        let rc = unsafe { id_macos_capture_resize(self.ptr, width, height) };
        if rc != 0 {
            return Err(anyhow!("failed to resize macOS virtual display/encoder"));
        }
        Ok(())
    }

    fn reconfigure(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_mbps: u32,
        hidpi: u32,
        max_pixel_edge: u32,
    ) -> Result<()> {
        if self.ptr.is_null() {
            return Err(anyhow!("capture handle already stopped"));
        }
        let rc = unsafe {
            id_macos_capture_reconfigure(
                self.ptr,
                width,
                height,
                fps,
                bitrate_mbps,
                hidpi,
                max_pixel_edge,
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "failed to reconfigure macOS virtual display/encoder"
            ));
        }
        Ok(())
    }

    fn update_stream_quality(
        &mut self,
        fps: u32,
        bitrate_mbps: u32,
        max_pixel_edge: u32,
    ) -> Result<()> {
        if self.ptr.is_null() {
            return Err(anyhow!("capture handle already stopped"));
        }
        let rc = unsafe {
            id_macos_capture_update_stream_quality(self.ptr, fps, bitrate_mbps, max_pixel_edge)
        };
        if rc != 0 {
            return Err(anyhow!(
                "failed to update macOS stream quality (fps={fps}, bitrate={bitrate_mbps}Mbps, max_edge={max_pixel_edge})"
            ));
        }
        Ok(())
    }

    fn request_keyframe(&self) {
        if !self.ptr.is_null() {
            unsafe { id_macos_capture_request_keyframe(self.ptr) };
        }
    }

    fn set_paused(&mut self, paused: bool) -> Result<()> {
        if self.ptr.is_null() {
            return Ok(());
        }
        let rc = unsafe { id_macos_capture_set_paused(self.ptr, if paused { 1 } else { 0 }) };
        if rc != 0 {
            return Err(anyhow!("failed to set macOS capture paused={paused}"));
        }
        Ok(())
    }

    fn set_low_power(&mut self, enabled: bool) -> Result<()> {
        self.set_low_power_flags(if enabled { 7 } else { 0 })
    }

    fn set_low_power_flags(&mut self, flags: u32) -> Result<()> {
        if self.ptr.is_null() {
            return Ok(());
        }
        let rc = unsafe { id_macos_capture_set_low_power(self.ptr, flags as i32) };
        if rc != 0 {
            return Err(anyhow!("failed to set macOS capture low_power_flags={flags}"));
        }
        Ok(())
    }

    fn set_show_cursor(&mut self, show_cursor: bool) -> Result<()> {
        if self.ptr.is_null() {
            return Ok(());
        }
        let rc = unsafe {
            id_macos_capture_set_show_cursor(self.ptr, if show_cursor { 1 } else { 0 })
        };
        if rc != 0 {
            return Err(anyhow!("failed to set macOS capture show_cursor={show_cursor}"));
        }
        Ok(())
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()> {
        self.inject_input_with_sidecar_touch(event, false)
    }

    fn inject_input_with_sidecar_touch(
        &self,
        event: &InputEvent,
        sidecar_touch: bool,
    ) -> Result<()> {
        if self.ptr.is_null() || self.is_window_capture {
            return Ok(());
        }
        static WARNED_NO_AX: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !is_accessibility_trusted() {
            if !WARNED_NO_AX.swap(true, std::sync::atomic::Ordering::AcqRel) {
                crate::log_events::emit(crate::log_events::LogEvent::AccessibilityNotGranted {
                    context: crate::log_events::Public("macOS CGEventPost mouse/keyboard injection attempted"),
                });
            }
            return Ok(());
        }
        let (mut vw, mut vh) = (0u32, 0u32);
        unsafe { id_macos_capture_size(self.ptr, &mut vw, &mut vh) };
        let sidecar_flag = if sidecar_touch { 1 } else { 0 };
        match *event {
            InputEvent::MouseDown {
                x,
                y,
                right_click,
                tap_count,
            } => {
                let kind = if right_click {
                    4
                } else if tap_count >= 2 {
                    5
                } else {
                    0
                };
                unsafe { id_macos_inject_mouse(self.ptr, vw, vh, kind, x, y, sidecar_flag) };
            }
            InputEvent::MouseMoved { x, y } => {
                unsafe { id_macos_inject_mouse(self.ptr, vw, vh, 6, x, y, 0) };
            }
            InputEvent::MouseDragged { x, y } => {
                unsafe { id_macos_inject_mouse(self.ptr, vw, vh, 1, x, y, sidecar_flag) };
            }
            InputEvent::MouseUp { x, y, double_click } => {
                let kind = if double_click { 3 } else { 2 };
                unsafe { id_macos_inject_mouse(self.ptr, vw, vh, kind, x, y, sidecar_flag) };
            }
            InputEvent::KeySpecial { key_code } => {
                unsafe { id_macos_inject_key_code(key_code) };
            }
            InputEvent::KeyUnicode { ch } => {
                unsafe { id_macos_inject_unicode(ch) };
            }
            InputEvent::KeyText { ref text } => {
                let mut units: Vec<u16> = text.encode_utf16().take(64).collect();
                if units.last().is_some_and(|&u| (0xD800..=0xDBFF).contains(&u)) {
                    units.pop();
                }
                if !units.is_empty() {
                    unsafe { id_macos_inject_text(units.as_ptr(), units.len()) };
                }
            }
            InputEvent::KeyModified {
                key_code,
                ch,
                modifiers,
            } => {
                if let Some(kc) = key_code {
                    unsafe { id_macos_inject_key_code_mods(kc, modifiers) };
                } else if let Some(u) = ch {
                    unsafe { id_macos_inject_unicode_mods(u, modifiers) };
                }
            }
            InputEvent::Scroll { dx, dy } => {
                unsafe { id_macos_inject_scroll(self.ptr, dx, dy, sidecar_flag) };
            }
        }
        Ok(())
    }

    fn move_cursor_to_display(&self) -> Result<()> {
        let _ = self.move_cursor_to_display_with_sidecar_touch(false)?;
        Ok(())
    }

    fn move_cursor_to_display_with_sidecar_touch(&self, sidecar_touch: bool) -> Result<bool> {
        if self.ptr.is_null() || self.is_window_capture || !is_accessibility_trusted() {
            return Ok(false);
        }
        let fallback_restore = unsafe {
            id_macos_move_cursor_to_display(self.ptr, if sidecar_touch { 1 } else { 0 })
        };
        Ok(fallback_restore != 0)
    }

    fn query_cursor(&self) -> Option<CursorState> {
        if self.ptr.is_null() {
            return None;
        }
        let (mut vw, mut vh) = (0u32, 0u32);
        unsafe { id_macos_capture_size(self.ptr, &mut vw, &mut vh) };
        let mut x = 0u32;
        let mut y = 0u32;
        let mut vis = 0i32;
        let ok = unsafe { id_macos_query_cursor(self.ptr, vw, vh, &mut x, &mut y, &mut vis) };
        if ok != 0 {
            Some(CursorState {
                x,
                y,
                visible: vis != 0,
            })
        } else {
            None
        }
    }

    fn cursor_image_png(&self) -> Option<Vec<u8>> {
        if self.ptr.is_null() {
            return None;
        }
        let (mut vw, mut vh) = (0u32, 0u32);
        unsafe { id_macos_capture_size(self.ptr, &mut vw, &mut vh) };
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let ok = unsafe { id_macos_cursor_png(self.ptr, vw, vh, &mut ptr, &mut len) };
        if ok != 0 && !ptr.is_null() && len > 0 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
            unsafe { id_macos_free_bytes(ptr) };
            Some(bytes)
        } else {
            None
        }
    }

    fn save_screenshot_png(&self, dest: &std::path::Path) -> Result<()> {
        if self.ptr.is_null() {
            return Err(anyhow!("macOS capture handle is closed"));
        }
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let ok = unsafe { id_macos_capture_screenshot_png(self.ptr, &mut ptr, &mut len) };
        if ok != 0 && !ptr.is_null() && len > 0 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
            unsafe { id_macos_free_bytes(ptr) };
            std::fs::write(dest, &bytes)?;
            return Ok(());
        }
        // Fallback when lastPixelBuffer is empty (e.g. stream currently paused): capture target
        // display bounds silently via macOS built-in `screencapture`.
        let did = unsafe { id_macos_capture_display_id(self.ptr) };
        capture_macos_display_bounds_png(did, dest)
    }

    fn cursor_image_png_if_changed(&self, last_hash: &mut u64) -> Option<Vec<u8>> {
        if self.ptr.is_null() {
            return None;
        }
        let (mut vw, mut vh) = (0u32, 0u32);
        unsafe { id_macos_capture_size(self.ptr, &mut vw, &mut vh) };
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let rc = unsafe {
            id_macos_cursor_png_if_changed(self.ptr, vw, vh, last_hash, &mut ptr, &mut len)
        };
        if rc == 1 && !ptr.is_null() && len > 0 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
            unsafe { id_macos_free_bytes(ptr) };
            Some(bytes)
        } else {
            None
        }
    }

    fn stop(&mut self) {
        // Wake any blocked FrameReceiver immediately so stream_thread exits in parallel with SCStream stop.
        if !self.tx_box.is_null() {
            unsafe { (*self.tx_box).close() };
        }
        if !self.ptr.is_null() {
            unsafe { id_macos_capture_stop(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
        if !self.tx_box.is_null() {
            unsafe { drop(Box::from_raw(self.tx_box)) };
            self.tx_box = std::ptr::null_mut();
        }
    }

    fn backend_label(&self) -> Option<String> {
        Some("ScreenCaptureKit / VideoToolbox".to_string())
    }
}

impl Drop for MacCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn capture_macos_display_bounds_png(display_id: u32, dest: &std::path::Path) -> Result<()> {
    let target_did = if display_id != 0 {
        display_id
    } else {
        unsafe { id_macos_main_display_id() }
    };
    let (mut x, mut y, mut w, mut h) = (0i32, 0i32, 0u32, 0u32);
    let has_bounds =
        unsafe { id_macos_display_bounds(target_did, &mut x, &mut y, &mut w, &mut h) } != 0
            && w > 0
            && h > 0;
    if display_id != 0 && !has_bounds {
        return Err(anyhow!("目标显示器（ID {display_id}）不存在或已断开"));
    }

    // 1) Prefer in-process macOS native screenshot (ScreenCaptureKit SCScreenshotManager / CGDisplayCreateImage).
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut len: usize = 0;
    let native_ok = unsafe { id_macos_display_screenshot_png(target_did, &mut ptr, &mut len) };
    if native_ok != 0 && !ptr.is_null() && len > 0 {
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        unsafe { id_macos_free_bytes(ptr) };
        std::fs::write(dest, &bytes)?;
        return Ok(());
    }

    // 2) Fallback: `/usr/sbin/screencapture` CLI.
    // IMPORTANT: macOS `/usr/sbin/screencapture` does NOT support POSIX `--` (passing `--` makes it
    // exit with status 0 without writing any file!), and combining `-R{x},{y},{w},{h}` avoids getopt
    // misparsing negative x/y display coordinates as flags.
    let mut cmd = std::process::Command::new("/usr/sbin/screencapture");
    cmd.stdin(std::process::Stdio::null())
        .arg("-x")
        .arg("-t")
        .arg("png");
    if has_bounds {
        cmd.arg(format!("-R{x},{y},{w},{h}"));
    }
    cmd.arg(dest);
    let output = cmd.output()?;
    let stderr_txt = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let _ = std::fs::remove_file(dest);
        if stderr_txt.is_empty() {
            return Err(anyhow!("screencapture 退出状态异常: {}", output.status));
        }
        return Err(anyhow!(
            "screencapture 退出状态异常 ({}): {stderr_txt}",
            output.status
        ));
    }
    if std::fs::metadata(dest).is_err_and(|_| true)
        || std::fs::metadata(dest).is_ok_and(|m| m.len() == 0)
    {
        let _ = std::fs::remove_file(dest);
        if stderr_txt.is_empty() {
            return Err(anyhow!("screencapture 未生成有效 PNG 文件"));
        }
        return Err(anyhow!("screencapture 未生成有效 PNG 文件 ({stderr_txt})"));
    }
    Ok(())
}

impl DisplayBackend for MacOsBackend {
    fn supports_hidpi(&self) -> bool {
        true
    }

    fn supports_virtual_display(&self) -> bool {
        true
    }

    fn main_display_id(&self) -> u32 {
        unsafe { id_macos_main_display_id() }
    }

    fn display_bounds(&self, display_id: u32) -> Option<(i32, i32, u32, u32)> {
        let (mut x, mut y, mut w, mut h) = (0i32, 0i32, 0u32, 0u32);
        let ok = unsafe { id_macos_display_bounds(display_id, &mut x, &mut y, &mut w, &mut h) };
        if ok != 0 {
            Some((x, y, w, h))
        } else {
            None
        }
    }

    fn list_additional_displays(&self) -> Vec<(u32, String, i32, i32, u32, u32)> {
        let main_id = self.main_display_id();
        let mut ids = [0u32; 32];
        let count = unsafe { id_macos_list_online_displays(ids.as_mut_ptr(), ids.len() as u32) }
            as usize;
        let mut out = Vec::new();
        let mut ext_idx = 0usize;
        for &did in &ids[..count.min(ids.len())] {
            if did == 0 || did == main_id {
                continue;
            }
            if let Some((x, y, w, h)) = self.display_bounds(did) {
                ext_idx += 1;
                out.push((did, format!("外接显示器 {ext_idx}"), x, y, w, h));
            }
        }
        out
    }

    fn save_display_screenshot_png(
        &self,
        display_id: u32,
        _ffmpeg_path: &str,
        dest: &std::path::Path,
    ) -> Result<()> {
        capture_macos_display_bounds_png(display_id, dest)
    }

    fn create_standalone_virtual_display(
        &self,
        name: &str,
        width: u32,
        height: u32,
        serial_num: u32,
    ) -> Result<Box<dyn StandaloneVirtualDisplayHandle>> {
        let c_name = CString::new(name)?;
        let ptr = unsafe {
            id_macos_virtual_display_create(c_name.as_ptr(), width, height, serial_num)
        };
        if ptr.is_null() {
            return Err(anyhow!(
                "创建 macOS 独立虚拟屏失败（请确认系统版本支持 CGVirtualDisplay）"
            ));
        }
        let display_id = unsafe { id_macos_virtual_display_id(ptr) };
        Ok(Box::new(MacStandaloneVirtualDisplay { ptr, display_id }))
    }

    fn capabilities(&self) -> crate::platform::PlatformCapabilities {
        crate::platform::PlatformCapabilities {
            hidpi: true,
            virtual_display: true,
            screen_lock_detection: true,
            live_abr_quality: true,
            true_capture_pause: true,
            accessibility_permission_required: true,
            accessibility_granted: is_accessibility_trusted(),
            screen_recording_permission_required: true,
            screen_recording_granted: unsafe { id_macos_is_screen_capture_granted() } != 0,
            secure_desktop_capture: false,
            can_send_sas: false,
            sidecar_touch: true,
        }
    }

    fn set_sidecar_touch_enabled(&self, enabled: bool) {
        unsafe { id_macos_set_sidecar_touch_enabled(if enabled { 1 } else { 0 }) };
    }

    fn set_sidecar_tap_active(&self, active: bool) {
        unsafe { id_macos_set_sidecar_tap_active(if active { 1 } else { 0 }) };
    }

    fn sidecar_tap_ready(&self) -> Option<bool> {
        Some(unsafe { id_macos_sidecar_tap_ready() != 0 })
    }

    fn restore_sidecar_cursor(&self) {
        unsafe { id_macos_restore_sidecar_cursor() };
    }

    fn finish_sidecar_hotkey(&self) {
        unsafe { id_macos_finish_sidecar_hotkey() };
    }

    fn request_permission(&self, kind: &str) -> Result<String> {
        match kind {
            "screen_recording" => {
                let granted = unsafe { id_macos_request_permission(0) } != 0;
                if granted {
                    Ok("屏幕录制权限已授权，可直接连接使用。".to_string())
                } else {
                    Ok("已在主机上打开「系统设置 → 隐私与安全性 → 屏幕录制」。请勾选当前终端或 idis（升级版本后请先关闭再重新打开），然后重启 idis。".to_string())
                }
            }
            "accessibility" => {
                invalidate_accessibility_cache();
                let granted = unsafe { id_macos_request_permission(1) } != 0;
                if granted {
                    Ok("辅助功能权限已授权，远程键鼠与触控已可用。".to_string())
                } else {
                    Ok("已在主机上打开「系统设置 → 隐私与安全性 → 辅助功能」。请勾选当前终端或 idis 后点击重新检测。".to_string())
                }
            }
            other => Err(anyhow!("未知权限类型: {other}")),
        }
    }

    fn recheck_permissions(&self) {
        invalidate_accessibility_cache();
        let _ = unsafe { id_macos_probe_screen_capture_permission() };
    }

    fn lock_host_screen(&self) -> Result<()> {
        if unsafe { id_macos_lock_screen() } != 0 {
            return Ok(());
        }
        let status = std::process::Command::new("/usr/bin/pmset")
            .arg("displaysleepnow")
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(anyhow!("macOS 锁屏命令退出异常: {status}"))
        }
    }

    fn host_system_info(&self, override_host_name: &str) -> HostSystemInfo {
        let mut info = CHostInfo {
            user_name: [0; 128],
            host_name: [0; 256],
            os_version: [0; 256],
            physical_memory: 0,
            cpu_count: 1,
        };
        unsafe { id_macos_get_host_info(&mut info) };
        let mut host_name = cbuf_to_string(&info.host_name);
        if !override_host_name.is_empty() {
            host_name = override_host_name.to_string();
        }
        HostSystemInfo {
            user_name: cbuf_to_string(&info.user_name),
            host_name,
            os_version: cbuf_to_string(&info.os_version),
            physical_memory: info.physical_memory,
            cpu_count: info.cpu_count,
        }
    }

    fn publish_bonjour(
        &self,
        service_name: &str,
        telemetry_port: u16,
        data_port: u16,
    ) -> Result<Box<dyn BonjourHandle>> {
        let c_name = CString::new(service_name)?;
        let ptr = unsafe { id_macos_bonjour_start(c_name.as_ptr(), telemetry_port, data_port) };
        if ptr.is_null() {
            return Err(anyhow!("failed to start macOS NSNetService Bonjour publisher"));
        }
        Ok(Box::new(MacBonjourHandle { ptr }))
    }

    fn supports_window_capture(&self) -> bool {
        true
    }

    fn list_shareable_windows(&self) -> Vec<crate::platform::ShareableWindowInfo> {
        let raw = unsafe { id_macos_list_shareable_windows() };
        if raw.is_null() {
            return Vec::new();
        }
        let parsed = unsafe {
            let s = std::ffi::CStr::from_ptr(raw).to_string_lossy();
            serde_json::from_str::<Vec<crate::platform::ShareableWindowInfo>>(&s).unwrap_or_default()
        };
        unsafe { id_macos_free_bytes(raw as *mut u8) };
        parsed
    }

    fn find_shareable_window(&self, window_id: u32) -> Option<crate::platform::ShareableWindowInfo> {
        let raw = unsafe { id_macos_get_shareable_window(window_id) };
        if raw.is_null() {
            return None;
        }
        let parsed = unsafe {
            let s = std::ffi::CStr::from_ptr(raw).to_string_lossy();
            serde_json::from_str::<crate::platform::ShareableWindowInfo>(&s).ok()
        };
        unsafe { id_macos_free_bytes(raw as *mut u8) };
        parsed
    }

    fn activate_shareable_window_on_display(
        &self,
        window_id: u32,
        target_display_id: Option<u32>,
    ) -> Result<()> {
        let did = target_display_id.unwrap_or(0);
        let rc = unsafe { id_macos_activate_window(window_id, did) };
        match rc {
            0 => Ok(()),
            -2 => anyhow::bail!("将窗口移动到指定屏幕需要开启 macOS「辅助功能」权限"),
            -3 => anyhow::bail!("目标屏幕当前未在线或未激活，请确认屏幕已连接/激活"),
            -4 => anyhow::bail!("未能定位或移动该应用窗口（可能为系统保护窗口或不支持调整位置）"),
            _ => anyhow::bail!("无法唤起目标窗口（窗口可能已关闭或无权限）"),
        }
    }

    fn read_clipboard_text(&self) -> Result<String> {
        let raw = unsafe { id_macos_clipboard_read() };
        if raw.is_null() {
            anyhow::bail!("无法读取主机剪贴板（当前可能处于无图形会话状态）");
        }
        let text = unsafe { std::ffi::CStr::from_ptr(raw).to_string_lossy().into_owned() };
        unsafe { id_macos_free_bytes(raw as *mut u8) };
        Ok(text)
    }

    fn write_clipboard_text(&self, text: &str) -> Result<()> {
        if text.len() > crate::platform::MAX_CLIPBOARD_BYTES {
            anyhow::bail!("剪贴板文本超出 64 KiB 上限");
        }
        let rc = unsafe { id_macos_clipboard_write(text.as_ptr(), text.len()) };
        if rc == 0 {
            Ok(())
        } else if rc == -2 {
            anyhow::bail!("剪贴板文本超出 64 KiB 上限")
        } else {
            anyhow::bail!("写入主机剪贴板失败")
        }
    }

    fn install_power_source_callback(&self, cb: std::sync::Arc<dyn Fn() + Send + Sync>) -> bool {
        use std::sync::{Arc, Mutex, OnceLock};
        type PowerSourceFn = Arc<dyn Fn() + Send + Sync>;
        static POWER_CB: OnceLock<Mutex<Option<PowerSourceFn>>> = OnceLock::new();
        extern "C" fn power_source_trampoline() {
            if let Some(lock) = POWER_CB.get() {
                let handler = lock.lock().ok().and_then(|g| g.clone());
                if let Some(f) = handler {
                    f();
                }
            }
        }
        let slot = POWER_CB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(cb);
        }
        unsafe { id_macos_power_source_watch_start(power_source_trampoline) != 0 }
    }

    fn supports_native_annotation_overlay(&self) -> bool {
        true
    }

    fn update_screen_annotations(&self, display_id: u32, payload_json: &str) {
        if display_id == 0 {
            return;
        }
        if let Ok(c_json) = CString::new(payload_json) {
            unsafe { id_macos_annotation_update(display_id, c_json.as_ptr()) };
        }
    }

    fn clear_all_screen_annotations(&self) {
        unsafe { id_macos_annotation_clear_all() };
    }

    fn update_host_hud(&self, display_id: u32, payload_json: &str) {
        if display_id == 0 {
            return;
        }
        if let Ok(c_json) = CString::new(payload_json) {
            unsafe { id_macos_host_hud_update(display_id, c_json.as_ptr()) };
        }
    }

    fn clear_all_host_huds(&self) {
        unsafe { id_macos_host_hud_clear_all() };
    }

    fn install_host_annotation_callback(
        &self,
        cb: std::sync::Arc<dyn Fn(u32, i32, f32, f32) + Send + Sync>,
    ) -> bool {
        use std::sync::{Arc, Mutex, OnceLock};
        type HostAnnotFn = Arc<dyn Fn(u32, i32, f32, f32) + Send + Sync>;
        static ANNOT_CB: OnceLock<Mutex<Option<HostAnnotFn>>> = OnceLock::new();
        extern "C" fn host_annot_trampoline(display_id: u32, kind: i32, x: f32, y: f32) {
            if let Some(lock) = ANNOT_CB.get() {
                let handler = lock.lock().ok().and_then(|g| g.clone());
                if let Some(f) = handler {
                    f(display_id, kind, x, y);
                }
            }
        }
        let slot = ANNOT_CB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(cb);
        }
        unsafe { id_macos_annotation_set_host_cb(host_annot_trampoline) != 0 }
    }

    fn supports_global_hotkeys(&self) -> bool {
        true
    }

    fn install_global_hotkey_callback(
        &self,
        cb: std::sync::Arc<dyn Fn(usize, u32) + Send + Sync>,
    ) -> bool {
        use std::sync::{Arc, Mutex, OnceLock};
        type GlobalHkFn = Arc<dyn Fn(usize, u32) + Send + Sync>;
        static GLOBAL_HK_CB: OnceLock<Mutex<Option<GlobalHkFn>>> = OnceLock::new();
        extern "C" fn global_hk_trampoline(slot_id: i32, cursor_display_id: u32) {
            if slot_id < 0 {
                return;
            }
            if let Some(lock) = GLOBAL_HK_CB.get() {
                let handler = lock.lock().ok().and_then(|g| g.clone());
                if let Some(f) = handler {
                    f(slot_id as usize, cursor_display_id);
                }
            }
        }
        let slot = GLOBAL_HK_CB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(cb);
        }
        unsafe { id_macos_global_hotkey_set_cb(global_hk_trampoline) != 0 }
    }

    fn set_global_hotkeys(&self, bindings: &[(usize, u32, u8)]) {
        let mut slots: Vec<i32> = Vec::with_capacity(bindings.len());
        let mut vks: Vec<i32> = Vec::with_capacity(bindings.len());
        let mut mods: Vec<u8> = Vec::with_capacity(bindings.len());
        for &(slot, vk, m) in bindings.iter().take(crate::user_config::MAX_GLOBAL_HOTKEYS) {
            slots.push(slot as i32);
            vks.push(vk as i32);
            mods.push(m);
        }
        let n = slots.len() as i32;
        if n == 0 {
            unsafe {
                id_macos_global_hotkey_set_bindings(
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                );
            }
        } else {
            unsafe {
                id_macos_global_hotkey_set_bindings(slots.as_ptr(), vks.as_ptr(), mods.as_ptr(), n);
            }
        }
    }

    fn list_physical_monitors(&self) -> Vec<crate::platform::PhysicalMonitorInfo> {
        let mut buf = vec![0u8; 16384];
        let rc = unsafe {
            id_macos_ddc_list_monitors(buf.as_mut_ptr() as *mut c_char, buf.len() as i32)
        };
        if rc < 0 {
            return Vec::new();
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let Ok(raw_json) = std::str::from_utf8(&buf[..end]) else {
            return Vec::new();
        };
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(raw_json) else {
            return Vec::new();
        };
        items
            .into_iter()
            .filter_map(|v| {
                let idx = v.get("index")?.as_u64()? as u32;
                let id = v.get("id")?.as_str()?.to_string();
                let name = v.get("name")?.as_str()?.to_string();
                let ddc_supported = v
                    .get("ddc_supported")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let current_input = v
                    .get("current_input")
                    .and_then(|x| x.as_u64())
                    .map(|n| n as u8);
                let current_input_label = current_input
                    .map(crate::platform::format_vcp_input_label)
                    .unwrap_or_else(|| "未知".to_string());
                Some(crate::platform::PhysicalMonitorInfo {
                    index: idx,
                    id,
                    name,
                    ddc_supported,
                    current_input,
                    current_input_label,
                })
            })
            .collect()
    }

    fn set_monitor_input(&self, monitor_match: &str, input_code: u8) -> Result<String> {
        let c_match = CString::new(monitor_match.trim())
            .map_err(|_| anyhow!("monitor_match contains invalid NUL byte"))?;
        let mut msg_buf = vec![0u8; 512];
        let rc = unsafe {
            id_macos_ddc_set_input(
                c_match.as_ptr(),
                input_code,
                msg_buf.as_mut_ptr() as *mut c_char,
                msg_buf.len() as i32,
            )
        };
        let end = msg_buf.iter().position(|&b| b == 0).unwrap_or(msg_buf.len());
        let msg = String::from_utf8_lossy(&msg_buf[..end]).trim().to_string();
        if rc == 0 {
            Ok(if msg.is_empty() {
                "External Display".to_string()
            } else {
                msg
            })
        } else {
            Err(anyhow!(if msg.is_empty() {
                "macOS DDC/CI 切源失败（当前接口可能不支持 DDC/CI）".to_string()
            } else {
                msg
            }))
        }
    }

    fn register_display_wake_callback(&self, cb: std::sync::Arc<dyn Fn() + Send + Sync>) {
        use std::sync::{Arc, Mutex, OnceLock};
        type WakeFn = Arc<dyn Fn() + Send + Sync>;
        static WAKE_CB: OnceLock<Mutex<Option<WakeFn>>> = OnceLock::new();
        extern "C" fn display_wake_trampoline() {
            if let Some(lock) = WAKE_CB.get() {
                let handler = lock.lock().ok().and_then(|g| g.clone());
                if let Some(f) = handler {
                    f();
                }
            }
        }
        let slot = WAKE_CB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(cb);
        }
        unsafe { id_macos_register_display_wake_callback(display_wake_trampoline) };
    }

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
        let (tx, rx) = if params.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(4)
        };
        let tx_box = Box::into_raw(Box::new(tx));
        let c_name = CString::new(format!("idis ({})", params.client_name))?;
        let use_virtual = if params.mode == CaptureMode::Extend { 1 } else { 0 };
        let ptr = if params.window_id != 0 {
            unsafe {
                id_macos_capture_start_window(
                    params.window_id,
                    params.width,
                    params.height,
                    params.hidpi,
                    params.max_pixel_edge,
                    params.fps,
                    params.bitrate_mbps,
                    if params.show_cursor { 1 } else { 0 },
                    if params.all_intra { 1 } else { 0 },
                    c_name.as_ptr(),
                    frame_trampoline,
                    tx_box as *mut c_void,
                )
            }
        } else {
            unsafe {
                id_macos_capture_start(
                    use_virtual,
                    params.display_id,
                    params.width,
                    params.height,
                    params.hidpi,
                    params.max_pixel_edge,
                    params.fps,
                    params.bitrate_mbps,
                    if params.show_cursor { 1 } else { 0 },
                    if params.all_intra { 1 } else { 0 },
                    params.display_serial,
                    c_name.as_ptr(),
                    frame_trampoline,
                    tx_box as *mut c_void,
                )
            }
        };
        if ptr.is_null() {
            unsafe { drop(Box::from_raw(tx_box)) };
            let screen_ok = unsafe { id_macos_is_screen_capture_granted() } != 0;
            if !screen_ok {
                return Err(anyhow!(
                    "macOS 拒绝了屏幕录制权限：请前往「系统设置 → 隐私与安全性 → 屏幕录制」勾选当前终端或 idis（升级版本后请先关闭再重新打开），然后重启 idis。（Screen Recording permission denied）"
                ));
            }
            return Err(anyhow!(
                "启动 macOS 屏幕采集失败（虚拟屏或 ScreenCaptureKit 尚未就绪，请稍后重试或重新连接）"
            ));
        }
        Ok((
            Box::new(MacCaptureHandle {
                ptr,
                tx_box,
                is_window_capture: params.window_id != 0,
            }),
            rx,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_bridge_headless_smoke_and_sidecar_lifecycle() {
        let backend = MacOsBackend;
        let caps = backend.capabilities();
        assert!(caps.hidpi);
        assert!(caps.virtual_display);
        assert!(caps.sidecar_touch);

        let info = backend.host_system_info("smoke-host");
        assert_eq!(info.host_name, "smoke-host");
        assert!(info.cpu_count >= 1);

        let lo_ip = resolve_interface_ip_native("lo0");
        assert!(
            lo_ip.is_some_and(|ip| ip.is_loopback()),
            "expected lo0 to resolve to loopback, got {lo_ip:?}"
        );

        // Sidecar lifecycle must be idempotent and safe under headless CI & ASan/TSan.
        backend.set_sidecar_touch_enabled(true);
        backend.set_sidecar_tap_active(true);
        backend.finish_sidecar_hotkey();
        backend.restore_sidecar_cursor();
        backend.set_sidecar_tap_active(false);
        backend.set_sidecar_touch_enabled(false);
        backend.finish_sidecar_hotkey();
        backend.restore_sidecar_cursor();

        // Main-thread RunLoop & idle memory reclaim guards must never crash on worker threads.
        pump_main_runloop();
        reclaim_idle_memory();

        // Native IOKit power-source query must be safe under headless CI & ASan.
        let pwr = backend.power_status();
        assert!(pwr.battery_percent.is_none_or(|p| p <= 100));
    }
}
