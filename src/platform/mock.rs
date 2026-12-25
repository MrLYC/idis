use crate::platform::touch_cursor::{
    TouchCursorAnchor, TouchRestorePoint, TOUCH_POSITION_TOLERANCE_PX, TOUCH_RESTORE_DELAY_MS,
};
use crate::platform::{
    bounded_frame_channel, format_vcp_input_label, latest_frame_channel, BonjourHandle,
    CaptureHandle, CaptureParams, CursorState, DisplayBackend, EncodedFrame, FrameReceiver,
    FrameSender, HostPowerStatus, HostSystemInfo, LinuxCaptureEnvStatus,
    LinuxFirewallInboundStatus, PhysicalMonitorInfo, PowerSourceKind,
    StandaloneVirtualDisplayHandle, WindowsFirewallInboundStatus,
};
use crate::protocol::messages::InputEvent;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Minimal valid H.264 Annex-B SPS + PPS + IDR slice bytes for cross-platform protocol testing.
pub const SYNTHETIC_H264_ANNEX_B: &[u8] = &[
    // SPS NAL (type 7)
    0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1E, 0xD9, 0x00, 0xA0, 0x47, 0xFE, 0xC8,
    // PPS NAL (type 8)
    0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80,
    // IDR NAL (type 5)
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF,
];

/// Minimal valid H.264 Annex-B non-IDR P-frame slice (NAL type 1) for IPPP DPB testing.
pub const SYNTHETIC_H264_P_FRAME: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22, 0x11, 0x00, 0xAA, 0xBB,
];

pub type ReconfigureRecord = (u32, u32, u32, u32, u32, u32);
pub type DisplayBoundsMap = Arc<Mutex<HashMap<u32, (i32, i32, u32, u32)>>>;
pub type HostAnnotationCallbackSlot = Arc<Mutex<Option<Arc<dyn Fn(u32, i32, f32, f32) + Send + Sync>>>>;
pub type GlobalHotkeyCallbackSlot = Arc<Mutex<Option<Arc<dyn Fn(usize, u32) + Send + Sync>>>>;
pub type GlobalHotkeysLog = Arc<Mutex<Vec<Vec<(usize, u32, u8)>>>>;
pub type AdditionalDisplayRecord = (u32, String, i32, i32, u32, u32);
pub type AdditionalDisplayList = Arc<Mutex<Vec<AdditionalDisplayRecord>>>;
pub type VirtualDisplayCreationRecord = (String, u32, u32, u32);
pub type VirtualDisplayCreationList = Arc<Mutex<Vec<VirtualDisplayCreationRecord>>>;

#[derive(Default)]
pub struct MockTouchCursorSim {
    pub enabled: AtomicBool,
    pub physical_pos: Mutex<(i32, i32)>,
    pub video_size: Mutex<(f64, f64)>,
    pub anchor: Mutex<TouchCursorAnchor>,
    pub restore_log: Mutex<Vec<(i32, i32)>>,
}

impl MockTouchCursorSim {
    pub fn set_physical_pos(&self, pos: (i32, i32)) {
        *self.physical_pos.lock().unwrap() = pos;
        if let Ok(mut a) = self.anchor.lock() {
            let _ = a.note_physical_position(pos, TOUCH_POSITION_TOLERANCE_PX);
        }
    }

    fn handle_input(
        &self,
        event: &InputEvent,
        rect: (i32, i32, u32, u32),
        sidecar_touch: bool,
    ) -> Option<TouchRestorePoint> {
        let (InputEvent::MouseDown { x, y, .. }
        | InputEvent::MouseDragged { x, y }
        | InputEvent::MouseUp { x, y, .. }) = event
        else {
            return None;
        };
        let (vw, vh) = *self.video_size.lock().unwrap();
        let gx = rect.0 + ((*x / vw.max(1.0)).clamp(0.0, 1.0) * rect.2.saturating_sub(1) as f64).round() as i32;
        let gy = rect.1 + ((*y / vh.max(1.0)).clamp(0.0, 1.0) * rect.3.saturating_sub(1) as f64).round() as i32;
        if !sidecar_touch {
            *self.physical_pos.lock().unwrap() = (gx, gy);
            return None;
        }
        let mut anchor = self.anchor.lock().ok()?;
        if matches!(event, InputEvent::MouseDown { .. }) {
            let live = *self.physical_pos.lock().unwrap();
            let _ = anchor.begin_contact(Some(live));
        }
        *self.physical_pos.lock().unwrap() = (gx, gy);
        anchor.note_injected((gx, gy));
        if matches!(event, InputEvent::MouseUp { .. }) {
            anchor.end_contact((gx, gy))
        } else {
            None
        }
    }
}

/// Cross-platform mock backend for testing on Linux/CI without macOS frameworks.
type DisplayWakeCb = Arc<dyn Fn() + Send + Sync>;

pub struct MockBackend {
    pub recorded_inputs: Arc<Mutex<Vec<InputEvent>>>,
    pub recorded_sidecar_inputs: Arc<Mutex<Vec<(InputEvent, bool)>>>,
    pub supports_sidecar_touch: Arc<AtomicBool>,
    pub touch_cursor_sim: Arc<MockTouchCursorSim>,
    pub sidecar_touch_enabled_calls: Arc<Mutex<Vec<bool>>>,
    pub sidecar_tap_active_calls: Arc<Mutex<Vec<bool>>>,
    pub restore_sidecar_cursor_calls: Arc<AtomicUsize>,
    pub finish_sidecar_hotkey_calls: Arc<AtomicUsize>,
    pub recorded_resizes: Arc<Mutex<Vec<(u32, u32)>>>,
    pub recorded_reconfigures: Arc<Mutex<Vec<ReconfigureRecord>>>,
    pub recorded_show_cursor: Arc<Mutex<Vec<bool>>>,
    pub recorded_quality_updates: Arc<Mutex<Vec<(u32, u32, u32)>>>,
    pub recorded_capture_modes: Arc<Mutex<Vec<crate::config::CaptureMode>>>,
    pub recorded_capture_display_ids: Arc<Mutex<Vec<u32>>>,
    pub recorded_capture_window_ids: Arc<Mutex<Vec<u32>>>,
    pub shareable_windows: Arc<Mutex<Vec<crate::platform::ShareableWindowInfo>>>,
    pub activated_windows: Arc<Mutex<Vec<u32>>>,
    pub clipboard_text: Arc<Mutex<String>>,
    pub list_windows_calls: Arc<AtomicUsize>,
    pub recorded_pauses: Arc<Mutex<Vec<bool>>>,
    pub keyframe_requests: Arc<AtomicUsize>,
    pub recorded_keyframe_targets: Arc<Mutex<Vec<(u32, u32)>>>,
    pub query_cursor_calls: Arc<AtomicUsize>,
    pub cursor_visible: Arc<AtomicBool>,
    pub cursor_pos: Arc<Mutex<(u32, u32)>>,
    pub cursor_png: Arc<Mutex<Option<Vec<u8>>>>,
    pub screen_locked: Arc<AtomicBool>,
    pub live_abr_quality: Arc<AtomicBool>,
    pub fail_quality_updates: Arc<AtomicBool>,
    pub fail_next_start_capture: Arc<AtomicBool>,
    pub manual_frame_mode: Arc<AtomicBool>,
    pub frame_senders: Arc<Mutex<Vec<FrameSender>>>,
    pub next_mock_display_id: Arc<AtomicU32>,
    pub mock_display_bounds: DisplayBoundsMap,
    pub accessibility_permission_required: Arc<AtomicBool>,
    pub accessibility_granted: Arc<AtomicBool>,
    pub screen_recording_permission_required: Arc<AtomicBool>,
    pub screen_recording_granted: Arc<AtomicBool>,
    pub recorded_permission_requests: Arc<Mutex<Vec<String>>>,
    pub recheck_permission_calls: Arc<AtomicUsize>,
    pub auto_grant_screen_recording_on_recheck: Arc<AtomicBool>,
    pub lock_host_screen_calls: Arc<AtomicUsize>,
    pub move_cursor_to_display_calls: Arc<AtomicUsize>,
    pub recorded_move_cursor_sidecar: Arc<Mutex<Vec<bool>>>,
    pub secure_desktop_capture: Arc<AtomicBool>,
    pub can_send_sas: Arc<AtomicBool>,
    pub sas_sent_calls: Arc<AtomicUsize>,
    pub additional_displays: AdditionalDisplayList,
    pub screenshot_version: Arc<AtomicU64>,
    pub recorded_virtual_display_creations: VirtualDisplayCreationList,
    pub power_status_state: Arc<Mutex<HostPowerStatus>>,
    pub supports_native_annotation_overlay: Arc<AtomicBool>,
    pub recorded_annotation_updates: Arc<Mutex<Vec<(u32, String)>>>,
    pub recorded_host_hud_updates: Arc<Mutex<Vec<(u32, String)>>>,
    pub host_annotation_cb: HostAnnotationCallbackSlot,
    pub recorded_global_hotkeys: GlobalHotkeysLog,
    pub global_hotkey_cb: GlobalHotkeyCallbackSlot,
    pub windows_firewall_status: Arc<AtomicU8>,
    pub linux_firewall_status: Arc<AtomicU8>,
    pub linux_capture_env: Arc<Mutex<LinuxCaptureEnvStatus>>,
    pub capture_degraded: Arc<AtomicBool>,
    pub win_no_active_display: Arc<AtomicBool>,
    pub mock_physical_monitors: Arc<Mutex<Vec<PhysicalMonitorInfo>>>,
    pub recorded_ddc_switches: Arc<Mutex<Vec<(String, u8)>>>,
    pub fail_ddc_switch: Arc<AtomicBool>,
    pub display_wake_cb: Arc<Mutex<Option<DisplayWakeCb>>>,
}

impl Default for MockBackend {
    fn default() -> Self {
        let mut bounds = HashMap::new();
        bounds.insert(1, (0, 0, 1440, 900));
        Self {
            recorded_inputs: Arc::new(Mutex::new(Vec::new())),
            recorded_sidecar_inputs: Arc::new(Mutex::new(Vec::new())),
            supports_sidecar_touch: Arc::new(AtomicBool::new(true)),
            touch_cursor_sim: Arc::new(MockTouchCursorSim::default()),
            sidecar_touch_enabled_calls: Arc::new(Mutex::new(Vec::new())),
            sidecar_tap_active_calls: Arc::new(Mutex::new(Vec::new())),
            restore_sidecar_cursor_calls: Arc::new(AtomicUsize::new(0)),
            finish_sidecar_hotkey_calls: Arc::new(AtomicUsize::new(0)),
            recorded_resizes: Arc::new(Mutex::new(Vec::new())),
            recorded_reconfigures: Arc::new(Mutex::new(Vec::new())),
            recorded_show_cursor: Arc::new(Mutex::new(Vec::new())),
            recorded_quality_updates: Arc::new(Mutex::new(Vec::new())),
            recorded_capture_modes: Arc::new(Mutex::new(Vec::new())),
            recorded_capture_display_ids: Arc::new(Mutex::new(Vec::new())),
            recorded_capture_window_ids: Arc::new(Mutex::new(Vec::new())),
            shareable_windows: Arc::new(Mutex::new(Vec::new())),
            activated_windows: Arc::new(Mutex::new(Vec::new())),
            clipboard_text: Arc::new(Mutex::new(String::new())),
            list_windows_calls: Arc::new(AtomicUsize::new(0)),
            recorded_pauses: Arc::new(Mutex::new(Vec::new())),
            keyframe_requests: Arc::new(AtomicUsize::new(0)),
            recorded_keyframe_targets: Arc::new(Mutex::new(Vec::new())),
            query_cursor_calls: Arc::new(AtomicUsize::new(0)),
            cursor_visible: Arc::new(AtomicBool::new(true)),
            cursor_pos: Arc::new(Mutex::new((100, 120))),
            cursor_png: Arc::new(Mutex::new(None)),
            screen_locked: Arc::new(AtomicBool::new(false)),
            live_abr_quality: Arc::new(AtomicBool::new(false)),
            fail_quality_updates: Arc::new(AtomicBool::new(false)),
            fail_next_start_capture: Arc::new(AtomicBool::new(false)),
            manual_frame_mode: Arc::new(AtomicBool::new(false)),
            frame_senders: Arc::new(Mutex::new(Vec::new())),
            next_mock_display_id: Arc::new(AtomicU32::new(100)),
            mock_display_bounds: Arc::new(Mutex::new(bounds)),
            accessibility_permission_required: Arc::new(AtomicBool::new(false)),
            accessibility_granted: Arc::new(AtomicBool::new(true)),
            screen_recording_permission_required: Arc::new(AtomicBool::new(false)),
            screen_recording_granted: Arc::new(AtomicBool::new(true)),
            recorded_permission_requests: Arc::new(Mutex::new(Vec::new())),
            recheck_permission_calls: Arc::new(AtomicUsize::new(0)),
            auto_grant_screen_recording_on_recheck: Arc::new(AtomicBool::new(false)),
            lock_host_screen_calls: Arc::new(AtomicUsize::new(0)),
            move_cursor_to_display_calls: Arc::new(AtomicUsize::new(0)),
            recorded_move_cursor_sidecar: Arc::new(Mutex::new(Vec::new())),
            secure_desktop_capture: Arc::new(AtomicBool::new(false)),
            can_send_sas: Arc::new(AtomicBool::new(false)),
            sas_sent_calls: Arc::new(AtomicUsize::new(0)),
            additional_displays: Arc::new(Mutex::new(Vec::new())),
            screenshot_version: Arc::new(AtomicU64::new(1)),
            recorded_virtual_display_creations: Arc::new(Mutex::new(Vec::new())),
            power_status_state: Arc::new(Mutex::new(HostPowerStatus {
                supported: true,
                has_battery: true,
                source: PowerSourceKind::AcPower,
                is_charging: true,
                battery_percent: Some(85),
            })),
            supports_native_annotation_overlay: Arc::new(AtomicBool::new(true)),
            recorded_annotation_updates: Arc::new(Mutex::new(Vec::new())),
            recorded_host_hud_updates: Arc::new(Mutex::new(Vec::new())),
            host_annotation_cb: Arc::new(Mutex::new(None)),
            recorded_global_hotkeys: Arc::new(Mutex::new(Vec::new())),
            global_hotkey_cb: Arc::new(Mutex::new(None)),
            windows_firewall_status: Arc::new(AtomicU8::new(
                WindowsFirewallInboundStatus::NotApplicable.as_u8(),
            )),
            linux_firewall_status: Arc::new(AtomicU8::new(
                LinuxFirewallInboundStatus::NotApplicable.as_u8(),
            )),
            linux_capture_env: Arc::new(Mutex::new(LinuxCaptureEnvStatus::default())),
            capture_degraded: Arc::new(AtomicBool::new(false)),
            win_no_active_display: Arc::new(AtomicBool::new(false)),
            mock_physical_monitors: Arc::new(Mutex::new(Vec::new())),
            recorded_ddc_switches: Arc::new(Mutex::new(Vec::new())),
            fail_ddc_switch: Arc::new(AtomicBool::new(false)),
            display_wake_cb: Arc::new(Mutex::new(None)),
        }
    }
}

impl MockBackend {
    /// Simulate a native macOS Host local mouse/Esc annotation event in tests.
    pub fn emit_host_annotation_event(&self, display_id: u32, kind: i32, x: f32, y: f32) {
        let cb = self.host_annotation_cb.lock().unwrap().clone();
        if let Some(f) = cb {
            f(display_id, kind, x, y);
        }
    }

    /// Simulate a macOS Carbon global hotkey press in tests by registered slot index.
    pub fn emit_global_hotkey(&self, slot_index: usize, cursor_display_id: u32) {
        let cb = self.global_hotkey_cb.lock().unwrap().clone();
        if let Some(f) = cb {
            f(slot_index, cursor_display_id);
        }
    }
    /// Return all currently live mock virtual display IDs (`id >= 100`) for ghost-display oracle checks.
    pub fn live_virtual_display_ids(&self) -> std::collections::BTreeSet<u32> {
        self.mock_display_bounds
            .lock()
            .unwrap()
            .keys()
            .copied()
            .filter(|&id| id >= 100)
            .collect()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Push a deterministic frame to the most recently started capture (used when `manual_frame_mode = true`).
    pub fn push_frame(&self, frame: EncodedFrame) -> bool {
        let senders = self.frame_senders.lock().unwrap();
        if let Some(tx) = senders.last() {
            tx.send_latest(frame)
        } else {
            false
        }
    }

    /// Push a deterministic frame to capture index `idx` (0-based).
    pub fn push_frame_to(&self, idx: usize, frame: EncodedFrame) -> bool {
        let senders = self.frame_senders.lock().unwrap();
        if let Some(tx) = senders.get(idx) {
            tx.send_latest(frame)
        } else {
            false
        }
    }

    /// Close capture sender at `idx` (0-based) to simulate unexpected capture termination (e.g. closed window).
    pub fn close_capture_sender(&self, idx: usize) -> bool {
        let senders = self.frame_senders.lock().unwrap();
        if let Some(tx) = senders.get(idx) {
            tx.close();
            true
        } else {
            false
        }
    }

    /// Set simulated host AC / battery power status for deterministic power-policy tests.
    pub fn set_power_status(&self, status: HostPowerStatus) {
        *self.power_status_state.lock().unwrap() = status;
    }

    /// Set simulated Windows Firewall inbound status for deterministic self-check & metrics tests.
    pub fn set_windows_firewall_status(&self, status: WindowsFirewallInboundStatus) {
        self.windows_firewall_status
            .store(status.as_u8(), Ordering::Release);
    }

    /// Set simulated Linux UFW / firewalld inbound status for deterministic self-check & metrics tests.
    pub fn set_linux_firewall_status(&self, status: LinuxFirewallInboundStatus) {
        self.linux_firewall_status
            .store(status.as_u8(), Ordering::Release);
    }

    /// Set simulated Linux capture environment status (`ffmpeg`, `DISPLAY`, Wayland).
    pub fn set_linux_capture_env(&self, status: LinuxCaptureEnvStatus) {
        *self.linux_capture_env.lock().unwrap() = status;
    }

    /// Set simulated capture degraded fallback flag (e.g. Windows `gdigrab` fallback).
    pub fn set_capture_degraded(&self, degraded: bool) {
        self.capture_degraded.store(degraded, Ordering::Release);
    }

    /// Set simulated Windows headless / no-active-display flag for self-check E2E tests.
    pub fn set_win_no_active_display(&self, no_display: bool) {
        self.win_no_active_display
            .store(no_display, Ordering::Release);
    }

    /// Fire the registered display-wake callback (simulates macOS `NSWorkspaceScreensDidWakeNotification`).
    pub fn emit_display_wake(&self) {
        let cb = self.display_wake_cb.lock().unwrap().clone();
        if let Some(f) = cb {
            f();
        }
    }
}

struct MockBonjour;
impl BonjourHandle for MockBonjour {
    fn stop(&mut self) {}
}

struct MockVirtualDisplay {
    display_id: u32,
    bounds_map: DisplayBoundsMap,
}

impl StandaloneVirtualDisplayHandle for MockVirtualDisplay {
    fn display_id(&self) -> u32 {
        self.display_id
    }

    fn stop(&mut self) {
        self.bounds_map.lock().unwrap().remove(&self.display_id);
    }
}

impl Drop for MockVirtualDisplay {
    fn drop(&mut self) {
        self.stop();
    }
}

struct MockCapture {
    display_id: u32,
    window_id: u32,
    bounds_map: DisplayBoundsMap,
    is_virtual: bool,
    touch_cursor_sim: Arc<MockTouchCursorSim>,
    stop_flag: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    size: Arc<Mutex<(u32, u32)>>,
    recorded_inputs: Arc<Mutex<Vec<InputEvent>>>,
    recorded_sidecar_inputs: Arc<Mutex<Vec<(InputEvent, bool)>>>,
    recorded_resizes: Arc<Mutex<Vec<(u32, u32)>>>,
    recorded_reconfigures: Arc<Mutex<Vec<ReconfigureRecord>>>,
    show_cursor: bool,
    recorded_show_cursor: Arc<Mutex<Vec<bool>>>,
    recorded_quality_updates: Arc<Mutex<Vec<(u32, u32, u32)>>>,
    recorded_pauses: Arc<Mutex<Vec<bool>>>,
    keyframe_requests: Arc<AtomicUsize>,
    recorded_keyframe_targets: Arc<Mutex<Vec<(u32, u32)>>>,
    query_cursor_calls: Arc<AtomicUsize>,
    cursor_visible: Arc<AtomicBool>,
    cursor_pos: Arc<Mutex<(u32, u32)>>,
    cursor_png: Arc<Mutex<Option<Vec<u8>>>>,
    fail_quality_updates: Arc<AtomicBool>,
    move_cursor_to_display_calls: Arc<AtomicUsize>,
    recorded_move_cursor_sidecar: Arc<Mutex<Vec<bool>>>,
    screenshot_version: Arc<AtomicU64>,
    tx: FrameSender,
    join: Option<thread::JoinHandle<()>>,
}

impl CaptureHandle for MockCapture {
    fn display_id(&self) -> Option<u32> {
        Some(self.display_id)
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        *self.size.lock().unwrap() = (width, height);
        self.recorded_resizes.lock().unwrap().push((width, height));
        Ok(())
    }

    fn set_paused(&mut self, paused: bool) -> Result<()> {
        self.paused.store(paused, Ordering::Release);
        self.recorded_pauses.lock().unwrap().push(paused);
        Ok(())
    }

    fn request_keyframe(&self) {
        self.keyframe_requests.fetch_add(1, Ordering::AcqRel);
        self.recorded_keyframe_targets
            .lock()
            .unwrap()
            .push((self.display_id, self.window_id));
    }

    fn set_show_cursor(&mut self, show_cursor: bool) -> Result<()> {
        if self.show_cursor == show_cursor {
            return Ok(());
        }
        self.show_cursor = show_cursor;
        self.recorded_show_cursor.lock().unwrap().push(show_cursor);
        Ok(())
    }

    fn update_stream_quality(
        &mut self,
        fps: u32,
        bitrate_mbps: u32,
        max_pixel_edge: u32,
    ) -> Result<()> {
        if self.fail_quality_updates.load(Ordering::Acquire) {
            return Err(anyhow!("injected update_stream_quality failure"));
        }
        self.recorded_quality_updates
            .lock()
            .unwrap()
            .push((fps, bitrate_mbps, max_pixel_edge));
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
        self.recorded_reconfigures
            .lock()
            .unwrap()
            .push((width, height, fps, bitrate_mbps, hidpi, max_pixel_edge));
        let (w, h) = if max_pixel_edge >= 320 {
            crate::platform::clamp_pixel_dimensions(width, height, max_pixel_edge)
        } else {
            (width, height)
        };
        self.resize(w, h)
    }

    fn inject_input(&self, event: &InputEvent) -> Result<()> {
        self.recorded_inputs.lock().unwrap().push(event.clone());
        self.recorded_sidecar_inputs
            .lock()
            .unwrap()
            .push((event.clone(), false));
        Ok(())
    }

    fn inject_input_with_sidecar_touch(
        &self,
        event: &InputEvent,
        sidecar_touch: bool,
    ) -> Result<()> {
        self.recorded_inputs.lock().unwrap().push(event.clone());
        self.recorded_sidecar_inputs
            .lock()
            .unwrap()
            .push((event.clone(), sidecar_touch));
        if self.touch_cursor_sim.enabled.load(Ordering::Acquire) {
            let rect = self
                .bounds_map
                .lock()
                .unwrap()
                .get(&self.display_id)
                .copied()
                .unwrap_or((0, 0, 1440, 900));
            let req = self.touch_cursor_sim.handle_input(event, rect, sidecar_touch);
            if let Some(req) = req {
                let sim = self.touch_cursor_sim.clone();
                let _ = thread::Builder::new()
                    .name("mock-touch-cursor-restore".to_string())
                    .stack_size(64 * 1024)
                    .spawn(move || {
                        thread::sleep(Duration::from_millis(TOUCH_RESTORE_DELAY_MS));
                        let live = *sim.physical_pos.lock().unwrap();
                        if let Ok(mut a) = sim.anchor.lock() {
                            if let Some(origin) = a.take_restore_if_unchanged(
                                Some(live),
                                req.generation,
                                TOUCH_POSITION_TOLERANCE_PX,
                            ) {
                                *sim.physical_pos.lock().unwrap() = origin;
                                sim.restore_log.lock().unwrap().push(origin);
                            }
                        }
                    });
            }
        }
        Ok(())
    }

    fn move_cursor_to_display(&self) -> Result<()> {
        self.move_cursor_to_display_calls
            .fetch_add(1, Ordering::AcqRel);
        self.recorded_move_cursor_sidecar
            .lock()
            .unwrap()
            .push(false);
        Ok(())
    }

    fn move_cursor_to_display_with_sidecar_touch(&self, sidecar_touch: bool) -> Result<bool> {
        self.move_cursor_to_display_calls
            .fetch_add(1, Ordering::AcqRel);
        self.recorded_move_cursor_sidecar
            .lock()
            .unwrap()
            .push(sidecar_touch);
        Ok(false)
    }

    fn query_cursor(&self) -> Option<CursorState> {
        self.query_cursor_calls.fetch_add(1, Ordering::AcqRel);
        let visible = self.cursor_visible.load(Ordering::Acquire);
        let (x, y) = *self.cursor_pos.lock().unwrap();
        Some(CursorState {
            x: if visible { x } else { 0 },
            y: if visible { y } else { 0 },
            visible,
        })
    }

    fn cursor_image_png(&self) -> Option<Vec<u8>> {
        self.cursor_png.lock().unwrap().clone()
    }

    fn save_screenshot_png(&self, dest: &std::path::Path) -> Result<()> {
        let ver = self.screenshot_version.load(Ordering::Acquire);
        write_mock_png(dest, self.display_id, ver)
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.tx.close();
        if self.is_virtual {
            self.bounds_map.lock().unwrap().remove(&self.display_id);
        }
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MockCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_mock_png(dest: &std::path::Path, display_id: u32, version: u64) -> Result<()> {
    // Valid minimal 1x1 transparent PNG bytes plus deterministic trailing version marker
    // so content-change detection tests can deterministically distinguish static vs changed frames.
    const MINIMAL_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
        0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
        0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
        0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
        0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let mut out = Vec::with_capacity(MINIMAL_PNG.len() + 12);
    out.extend_from_slice(MINIMAL_PNG);
    out.extend_from_slice(&display_id.to_be_bytes());
    out.extend_from_slice(&version.to_be_bytes());
    std::fs::write(dest, &out)?;
    Ok(())
}

impl DisplayBackend for MockBackend {
    fn supports_virtual_display(&self) -> bool {
        true
    }

    fn is_host_screen_locked(&self) -> bool {
        self.screen_locked.load(Ordering::Acquire)
    }

    fn main_display_id(&self) -> u32 {
        1
    }

    fn display_bounds(&self, display_id: u32) -> Option<(i32, i32, u32, u32)> {
        if let Some(b) = self
            .mock_display_bounds
            .lock()
            .unwrap()
            .get(&display_id)
            .copied()
        {
            return Some(b);
        }
        self.additional_displays
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _, _, _, _, _)| *id == display_id)
            .map(|(_, _, x, y, w, h)| (*x, *y, *w, *h))
    }

    fn list_additional_displays(&self) -> Vec<(u32, String, i32, i32, u32, u32)> {
        self.additional_displays.lock().unwrap().clone()
    }

    fn supports_window_capture(&self) -> bool {
        true
    }

    fn list_shareable_windows(&self) -> Vec<crate::platform::ShareableWindowInfo> {
        self.list_windows_calls.fetch_add(1, Ordering::AcqRel);
        self.shareable_windows.lock().unwrap().clone()
    }

    fn activate_shareable_window_on_display(
        &self,
        window_id: u32,
        _target_display_id: Option<u32>,
    ) -> Result<()> {
        let mut wins = self.shareable_windows.lock().unwrap();
        let Some(w) = wins.iter_mut().find(|w| w.id == window_id) else {
            return Err(anyhow!("目标窗口 #{window_id} 不存在或已关闭"));
        };
        w.on_screen = true;
        self.activated_windows.lock().unwrap().push(window_id);
        Ok(())
    }

    fn read_clipboard_text(&self) -> Result<String> {
        Ok(self.clipboard_text.lock().unwrap().clone())
    }

    fn write_clipboard_text(&self, text: &str) -> Result<()> {
        if text.len() > crate::platform::MAX_CLIPBOARD_BYTES {
            return Err(anyhow!("剪贴板文本超出 64 KiB 上限"));
        }
        *self.clipboard_text.lock().unwrap() = text.to_string();
        Ok(())
    }

    fn save_display_screenshot_png(
        &self,
        display_id: u32,
        _ffmpeg_path: &str,
        dest: &std::path::Path,
    ) -> Result<()> {
        let target = if display_id == 0 { 1 } else { display_id };
        if self.display_bounds(target).is_none() {
            return Err(anyhow!("目标显示器（ID {target}）不存在或已断开"));
        }
        let ver = self.screenshot_version.load(Ordering::Acquire);
        write_mock_png(dest, target, ver)
    }

    fn create_standalone_virtual_display(
        &self,
        name: &str,
        width: u32,
        height: u32,
        serial_num: u32,
    ) -> Result<Box<dyn StandaloneVirtualDisplayHandle>> {
        self.recorded_virtual_display_creations
            .lock()
            .unwrap()
            .push((name.to_string(), width, height, serial_num));
        let id = self.next_mock_display_id.fetch_add(1, Ordering::AcqRel);
        let x = ((id - 99) as i32) * 1600;
        self.mock_display_bounds
            .lock()
            .unwrap()
            .insert(id, (x, 0, width, height));
        Ok(Box::new(MockVirtualDisplay {
            display_id: id,
            bounds_map: self.mock_display_bounds.clone(),
        }))
    }

    fn capabilities(&self) -> crate::platform::PlatformCapabilities {
        crate::platform::PlatformCapabilities {
            hidpi: false,
            virtual_display: true,
            screen_lock_detection: true,
            live_abr_quality: self.live_abr_quality.load(Ordering::Acquire),
            true_capture_pause: true,
            accessibility_permission_required: self
                .accessibility_permission_required
                .load(Ordering::Acquire),
            accessibility_granted: self.accessibility_granted.load(Ordering::Acquire),
            screen_recording_permission_required: self
                .screen_recording_permission_required
                .load(Ordering::Acquire),
            screen_recording_granted: self.screen_recording_granted.load(Ordering::Acquire),
            secure_desktop_capture: self.secure_desktop_capture.load(Ordering::Acquire),
            can_send_sas: self.can_send_sas.load(Ordering::Acquire),
            sidecar_touch: self.supports_sidecar_touch.load(Ordering::Acquire),
        }
    }

    fn set_sidecar_touch_enabled(&self, enabled: bool) {
        self.sidecar_touch_enabled_calls
            .lock()
            .unwrap()
            .push(enabled);
    }

    fn set_sidecar_tap_active(&self, active: bool) {
        self.sidecar_tap_active_calls.lock().unwrap().push(active);
    }

    fn restore_sidecar_cursor(&self) {
        self.restore_sidecar_cursor_calls
            .fetch_add(1, Ordering::AcqRel);
    }

    fn finish_sidecar_hotkey(&self) {
        self.finish_sidecar_hotkey_calls
            .fetch_add(1, Ordering::AcqRel);
    }

    fn send_secure_attention_sequence(&self) -> Result<()> {
        if !self.can_send_sas.load(Ordering::Acquire) {
            anyhow::bail!("当前模式不支持发送 Ctrl+Alt+Del (SAS)");
        }
        self.sas_sent_calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn request_permission(&self, kind: &str) -> Result<String> {
        self.recorded_permission_requests
            .lock()
            .unwrap()
            .push(kind.to_string());
        match kind {
            "screen_recording" => Ok(if self.screen_recording_granted.load(Ordering::Acquire) {
                "屏幕录制权限已授权，可直接连接使用。".to_string()
            } else {
                "已在主机上打开「系统设置 → 隐私与安全性 → 屏幕录制」。".to_string()
            }),
            "accessibility" => Ok(if self.accessibility_granted.load(Ordering::Acquire) {
                "辅助功能权限已授权，远程键鼠与触控已可用。".to_string()
            } else {
                "已在主机上打开「系统设置 → 隐私与安全性 → 辅助功能」。".to_string()
            }),
            other => Err(anyhow!("未知权限类型: {other}")),
        }
    }

    fn recheck_permissions(&self) {
        self.recheck_permission_calls.fetch_add(1, Ordering::AcqRel);
        if self
            .auto_grant_screen_recording_on_recheck
            .load(Ordering::Acquire)
        {
            self.screen_recording_granted.store(true, Ordering::Release);
        }
    }

    fn lock_host_screen(&self) -> Result<()> {
        self.lock_host_screen_calls.fetch_add(1, Ordering::AcqRel);
        self.screen_locked.store(true, Ordering::Release);
        Ok(())
    }

    fn host_system_info(&self, override_host_name: &str) -> HostSystemInfo {
        let host_name = if override_host_name.is_empty() {
            "MacM1-Mock".to_string()
        } else {
            override_host_name.to_string()
        };
        HostSystemInfo {
            user_name: std::env::var("USER").unwrap_or_else(|_| "user".to_string()),
            host_name,
            os_version: "Version 15.0 (Mock)".to_string(),
            physical_memory: 16 * 1024 * 1024 * 1024,
            cpu_count: 8,
        }
    }

    fn publish_bonjour(
        &self,
        _service_name: &str,
        _telemetry_port: u16,
        _data_port: u16,
    ) -> Result<Box<dyn BonjourHandle>> {
        Ok(Box::new(MockBonjour))
    }

    fn start_capture(
        &self,
        params: &CaptureParams,
    ) -> Result<(Box<dyn CaptureHandle>, FrameReceiver)> {
        if self
            .screen_recording_permission_required
            .load(Ordering::Acquire)
            && !self.screen_recording_granted.load(Ordering::Acquire)
        {
            anyhow::bail!(
                "macOS 拒绝了屏幕录制权限：请前往「系统设置 → 隐私与安全性 → 屏幕录制」勾选当前终端或 idis。（Screen Recording permission denied）"
            );
        }
        if self.fail_next_start_capture.swap(false, Ordering::AcqRel) {
            anyhow::bail!("mock injected start_capture failure");
        }
        self.recorded_capture_modes.lock().unwrap().push(params.mode);
        self.recorded_capture_display_ids
            .lock()
            .unwrap()
            .push(params.display_id);
        if params.window_id != 0 {
            self.recorded_capture_window_ids
                .lock()
                .unwrap()
                .push(params.window_id);
        }
        let (tx, rx) = if params.all_intra {
            latest_frame_channel()
        } else {
            bounded_frame_channel(4)
        };
        let tx_close = tx.clone();
        self.frame_senders.lock().unwrap().push(tx.clone());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let size = Arc::new(Mutex::new((params.width, params.height)));

        let stop_bg = stop_flag.clone();
        let paused_bg = paused.clone();
        let manual_bg = self.manual_frame_mode.clone();
        let size_bg = size.clone();
        let interval = Duration::from_millis((1000 / params.fps.max(1)).max(10) as u64);

        let join = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                if paused_bg.load(Ordering::Acquire) || manual_bg.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let (w, h) = *size_bg.lock().unwrap();
                let frame = EncodedFrame {
                    width: w,
                    height: h,
                    bytes_per_row: w * 4,
                    annex_b: SYNTHETIC_H264_ANNEX_B.to_vec(),
                    is_keyframe: true,
                };
                if !tx.send_latest(frame) {
                    break;
                }
                thread::sleep(interval);
            }
        });

        let is_virtual = params.mode == crate::config::CaptureMode::Extend;
        let display_id = if is_virtual {
            let id = self.next_mock_display_id.fetch_add(1, Ordering::AcqRel);
            let x = ((id - 99) as i32) * 1600;
            self.mock_display_bounds
                .lock()
                .unwrap()
                .insert(id, (x, 0, params.width, params.height));
            id
        } else if params.display_id != 0 {
            params.display_id
        } else {
            1
        };

        Ok((
            Box::new(MockCapture {
                display_id,
                window_id: params.window_id,
                bounds_map: self.mock_display_bounds.clone(),
                is_virtual,
                touch_cursor_sim: self.touch_cursor_sim.clone(),
                stop_flag,
                paused,
                size,
                recorded_inputs: self.recorded_inputs.clone(),
                recorded_sidecar_inputs: self.recorded_sidecar_inputs.clone(),
                recorded_resizes: self.recorded_resizes.clone(),
                recorded_reconfigures: self.recorded_reconfigures.clone(),
                show_cursor: params.show_cursor,
                recorded_show_cursor: self.recorded_show_cursor.clone(),
                recorded_quality_updates: self.recorded_quality_updates.clone(),
                recorded_pauses: self.recorded_pauses.clone(),
                keyframe_requests: self.keyframe_requests.clone(),
                recorded_keyframe_targets: self.recorded_keyframe_targets.clone(),
                query_cursor_calls: self.query_cursor_calls.clone(),
                cursor_visible: self.cursor_visible.clone(),
                cursor_pos: self.cursor_pos.clone(),
                cursor_png: self.cursor_png.clone(),
                fail_quality_updates: self.fail_quality_updates.clone(),
                move_cursor_to_display_calls: self.move_cursor_to_display_calls.clone(),
                recorded_move_cursor_sidecar: self.recorded_move_cursor_sidecar.clone(),
                screenshot_version: self.screenshot_version.clone(),
                tx: tx_close,
                join: Some(join),
            }),
            rx,
        ))
    }

    fn power_status(&self) -> HostPowerStatus {
        *self.power_status_state.lock().unwrap()
    }

    fn supports_native_annotation_overlay(&self) -> bool {
        self.supports_native_annotation_overlay
            .load(Ordering::Acquire)
    }

    fn update_screen_annotations(&self, display_id: u32, payload_json: &str) {
        self.recorded_annotation_updates
            .lock()
            .unwrap()
            .push((display_id, payload_json.to_string()));
    }

    fn clear_all_screen_annotations(&self) {
        self.recorded_annotation_updates
            .lock()
            .unwrap()
            .push((0, r#"{"clear_all":true}"#.to_string()));
    }

    fn update_host_hud(&self, display_id: u32, payload_json: &str) {
        self.recorded_host_hud_updates
            .lock()
            .unwrap()
            .push((display_id, payload_json.to_string()));
    }

    fn clear_all_host_huds(&self) {
        self.recorded_host_hud_updates
            .lock()
            .unwrap()
            .push((0, r#"{"clear_all":true}"#.to_string()));
    }

    fn install_host_annotation_callback(
        &self,
        cb: std::sync::Arc<dyn Fn(u32, i32, f32, f32) + Send + Sync>,
    ) -> bool {
        *self.host_annotation_cb.lock().unwrap() = Some(cb);
        true
    }

    fn supports_global_hotkeys(&self) -> bool {
        self.supports_native_annotation_overlay
            .load(Ordering::Acquire)
    }

    fn install_global_hotkey_callback(
        &self,
        cb: std::sync::Arc<dyn Fn(usize, u32) + Send + Sync>,
    ) -> bool {
        *self.global_hotkey_cb.lock().unwrap() = Some(cb);
        true
    }

    fn set_global_hotkeys(&self, bindings: &[(usize, u32, u8)]) {
        self.recorded_global_hotkeys
            .lock()
            .unwrap()
            .push(bindings.to_vec());
    }

    fn windows_firewall_inbound_status(&self) -> WindowsFirewallInboundStatus {
        WindowsFirewallInboundStatus::from_u8(self.windows_firewall_status.load(Ordering::Acquire))
    }

    fn linux_firewall_inbound_status(
        &self,
        _port_min: u16,
        _port_max: u16,
    ) -> LinuxFirewallInboundStatus {
        LinuxFirewallInboundStatus::from_u8(self.linux_firewall_status.load(Ordering::Acquire))
    }

    fn linux_capture_env_status(&self, _ffmpeg_path: &str) -> LinuxCaptureEnvStatus {
        *self.linux_capture_env.lock().unwrap()
    }

    fn is_capture_degraded(&self) -> bool {
        self.capture_degraded.load(Ordering::Acquire)
    }

    fn is_win_no_active_display(&self) -> bool {
        self.win_no_active_display.load(Ordering::Acquire)
    }

    fn list_physical_monitors(&self) -> Vec<PhysicalMonitorInfo> {
        self.mock_physical_monitors.lock().unwrap().clone()
    }

    fn set_monitor_input(&self, monitor_match: &str, input_code: u8) -> Result<String> {
        self.recorded_ddc_switches
            .lock()
            .unwrap()
            .push((monitor_match.to_string(), input_code));
        if self.fail_ddc_switch.load(Ordering::Acquire) {
            return Err(anyhow!("模拟本机 DDC/CI 切源失败"));
        }
        let needle = monitor_match.trim().to_ascii_lowercase();
        let mut mons = self.mock_physical_monitors.lock().unwrap();
        if let Some(m) = mons.iter_mut().find(|m| {
            needle.is_empty()
                || m.name.to_ascii_lowercase().contains(&needle)
                || m.id.to_ascii_lowercase().contains(&needle)
        }) {
            m.current_input = Some(input_code);
            m.current_input_label = format_vcp_input_label(input_code);
            return Ok(m.name.clone());
        }
        Ok(format!("mock-monitor ({})", format_vcp_input_label(input_code)))
    }

    fn register_display_wake_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.display_wake_cb.lock().unwrap() = Some(cb);
    }
}
