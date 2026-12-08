use super::flow_control::{ActiveCapture, SharedCaptureHandle};
use super::{unix_now_secs, ClientSession, SessionRegistry};
use crate::platform::{DisplayBackend, StandaloneVirtualDisplayHandle};
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

pub const MAX_STANDALONE_VIRTUAL_DISPLAYS: usize = 4;

pub(super) struct ResolvedScreenTarget {
    pub handle: Option<SharedCaptureHandle>,
    pub frame_seq: Option<Arc<AtomicU64>>,
    pub display_id: u32,
    pub label: String,
}

/// Shared screen-target resolver used by iPad live mirroring, continuous screenshots, and target listing.
/// Canonicalizes `"web:independent"` to `"independent"` and checks both `standalone_web_capture` and
/// `custom_web_captures["independent"]`.
pub(super) fn resolve_screen_target_from_parts(
    screen_id: &str,
    backend: &Arc<dyn DisplayBackend>,
    sessions: &Arc<Mutex<HashMap<String, ClientSession>>>,
    standalone_virtual_displays: &Arc<Mutex<Vec<StandaloneVirtualDisplayEntry>>>,
    standalone_web_capture: &Arc<Mutex<Option<ActiveCapture>>>,
    custom_web_captures: &Arc<Mutex<HashMap<String, ActiveCapture>>>,
) -> Option<ResolvedScreenTarget> {
    let raw = screen_id.trim();
    let id = if raw.is_empty() || raw.eq_ignore_ascii_case("main") {
        "main"
    } else if raw.eq_ignore_ascii_case("web:independent")
        || raw.eq_ignore_ascii_case("independent")
    {
        "independent"
    } else {
        raw
    };

    if id == "main" {
        let main_did = backend.main_display_id();
        let (handle, frame_seq) = custom_web_captures
            .lock()
            .ok()
            .and_then(|m| {
                m.get("main")
                    .map(|c| (Some(c.handle.clone()), Some(c.frame_seq.clone())))
            })
            .unwrap_or((None, None));
        return Some(ResolvedScreenTarget {
            handle,
            frame_seq,
            display_id: main_did,
            label: "电脑主屏幕".to_string(),
        });
    }

    if let Some(rest) = id.strip_prefix("vd:") {
        let vd_id = rest.parse::<u64>().ok()?;
        let (display_id, name) = standalone_virtual_displays
            .lock()
            .ok()?
            .iter()
            .find(|v| v.id == vd_id && v.active && v.display_id != 0)
            .map(|v| (v.display_id, v.name.clone()))?;
        if display_id == 0 {
            return None;
        }
        let key = format!("vd:{vd_id}");
        let (handle, frame_seq) = custom_web_captures
            .lock()
            .ok()
            .and_then(|m| {
                m.get(&key)
                    .map(|c| (Some(c.handle.clone()), Some(c.frame_seq.clone())))
            })
            .unwrap_or((None, None));
        return Some(ResolvedScreenTarget {
            handle,
            frame_seq,
            display_id,
            label: format!("虚拟屏 · {name}"),
        });
    }

    if let Some(rest) = id.strip_prefix("display:") {
        let did = rest.parse::<u32>().ok()?;
        if did == 0 {
            return None;
        }
        let extra_name = backend
            .list_additional_displays()
            .into_iter()
            .find(|(d, _, _, _, _, _)| *d == did)
            .map(|(_, n, _, _, _, _)| n);
        if extra_name.is_none() && backend.display_bounds(did).is_none() {
            return None;
        }
        let key = format!("display:{did}");
        let (handle, frame_seq) = custom_web_captures
            .lock()
            .ok()
            .and_then(|m| {
                m.get(&key)
                    .map(|c| (Some(c.handle.clone()), Some(c.frame_seq.clone())))
            })
            .unwrap_or((None, None));
        return Some(ResolvedScreenTarget {
            handle,
            frame_seq,
            display_id: did,
            label: extra_name.unwrap_or_else(|| format!("显示器 #{did}")),
        });
    }

    if let Some(fp_or_name) = id.strip_prefix("ipad:") {
        let fp_clean = fp_or_name.trim();
        if fp_clean.is_empty() {
            return None;
        }
        let (handle, frame_seq, label) = {
            let map = sessions.lock().ok()?;
            let (k, sess) = map.iter().find(|(k, s)| {
                s.capture.is_some()
                    && (s
                        .fingerprint
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case(fp_clean))
                        || s.handshake
                            .as_ref()
                            .is_some_and(|h| h.name.trim().eq_ignore_ascii_case(fp_clean))
                        || k.eq_ignore_ascii_case(fp_clean))
            })?;
            let cap = sess.capture.as_ref()?;
            let name = sess
                .handshake
                .as_ref()
                .map(|h| h.name.trim())
                .filter(|n| !n.is_empty())
                .unwrap_or(k.as_str());
            (
                cap.handle.clone(),
                cap.frame_seq.clone(),
                format!("iPad · {name}"),
            )
        };
        let display_id = handle
            .lock()
            .ok()
            .and_then(|g| g.display_id())
            .unwrap_or(0);
        return Some(ResolvedScreenTarget {
            handle: Some(handle),
            frame_seq: Some(frame_seq),
            display_id,
            label,
        });
    }

    if id == "independent" {
        // Only treat a Web capture as `"independent"` when it actually owns a virtual display
        // (never a physical fallback monitor on Linux/Windows or macOS Mirror/Main).
        let cap_info = standalone_web_capture
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .filter(|c| c.owns_virtual_display)
                    .map(|c| (c.handle.clone(), c.frame_seq.clone()))
            })
            .or_else(|| {
                custom_web_captures.lock().ok().and_then(|m| {
                    m.get("independent")
                        .filter(|c| c.owns_virtual_display)
                        .map(|c| (c.handle.clone(), c.frame_seq.clone()))
                })
            });
        let (handle, frame_seq) = cap_info?;
        let display_id = handle
            .lock()
            .ok()
            .and_then(|g| g.display_id())
            .unwrap_or(0);
        if display_id == 0 {
            return None;
        }
        return Some(ResolvedScreenTarget {
            handle: Some(handle),
            frame_seq: Some(frame_seq),
            display_id,
            label: "独立网页副屏".to_string(),
        });
    }

    None
}

pub(super) struct StandaloneVirtualDisplayEntry {
    pub id: u64,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub serial_num: u32,
    pub display_id: u32,
    pub active: bool,
    pub created_at_unix: u64,
    pub handle: Option<Box<dyn StandaloneVirtualDisplayHandle>>,
}

impl StandaloneVirtualDisplayEntry {
    fn to_info(&self) -> StandaloneVirtualDisplayInfo {
        StandaloneVirtualDisplayInfo {
            id: self.id,
            name: self.name.clone(),
            width: self.width,
            height: self.height,
            serial_num: self.serial_num,
            display_id: self.display_id,
            active: self.active,
            created_at_unix: self.created_at_unix,
        }
    }

    fn to_config(&self) -> crate::user_config::VirtualDisplayConfig {
        crate::user_config::VirtualDisplayConfig {
            id: self.id,
            name: self.name.clone(),
            width: self.width,
            height: self.height,
            serial_num: self.serial_num,
            active: self.active,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StandaloneVirtualDisplayInfo {
    pub id: u64,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub serial_num: u32,
    pub display_id: u32,
    pub active: bool,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScreenTargetInfo {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub display_id: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_main: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_fingerprint: Option<String>,
}

fn sanitize_virtual_display_name(raw: &str, seq: u64) -> String {
    let cleaned = crate::user_config::sanitize_single_line(raw, 48);
    if cleaned.is_empty() {
        format!("虚拟屏 {seq}")
    } else {
        cleaned
    }
}

impl SessionRegistry {
    pub fn list_standalone_virtual_displays(&self) -> Vec<StandaloneVirtualDisplayInfo> {
        self.standalone_virtual_displays
            .lock()
            .unwrap()
            .iter()
            .map(StandaloneVirtualDisplayEntry::to_info)
            .collect()
    }

    pub(super) fn export_virtual_display_configs(
        &self,
    ) -> Vec<crate::user_config::VirtualDisplayConfig> {
        self.standalone_virtual_displays
            .lock()
            .unwrap()
            .iter()
            .map(StandaloneVirtualDisplayEntry::to_config)
            .collect()
    }

    fn persist_virtual_displays(&self) {
        let cfgs = self.export_virtual_display_configs();
        self.persist_config_patch(|c| c.virtual_displays = cfgs);
    }

    /// Restore persisted standalone virtual displays on startup.
    /// Entries with `active: true` are immediately re-mounted using their persisted `serial_num`
    /// so macOS WindowServer preserves display arrangement & window positions across restarts.
    pub(super) fn restore_virtual_displays_from_config(
        &self,
        saved: &[crate::user_config::VirtualDisplayConfig],
    ) {
        let _op = self.virtual_display_op_lock.lock().unwrap();
        let now = unix_now_secs();
        let can_activate = self.backend.supports_virtual_display() && !self.is_low_power();
        let mut restored = Vec::with_capacity(saved.len().min(MAX_STANDALONE_VIRTUAL_DISPLAYS));
        for cfg in saved.iter().take(MAX_STANDALONE_VIRTUAL_DISPLAYS) {
            let (active, display_id, handle) = if cfg.active && can_activate {
                match self.backend.create_standalone_virtual_display(
                    &cfg.name,
                    cfg.width,
                    cfg.height,
                    cfg.serial_num,
                ) {
                    Ok(h) => {
                        let did = h.display_id();
                        info!(
                            "Restored active standalone virtual display #{} '{}' ({}x{}, serial={:#010x}, display_id={})",
                            cfg.id, cfg.name, cfg.width, cfg.height, cfg.serial_num, did
                        );
                        (true, did, Some(h))
                    }
                    Err(e) => {
                        warn!(
                            "Failed to auto-activate persisted virtual display #{} '{}': {e:#}; keeping inactive",
                            cfg.id, cfg.name
                        );
                        (false, 0, None)
                    }
                }
            } else {
                (false, 0, None)
            };
            restored.push(StandaloneVirtualDisplayEntry {
                id: cfg.id,
                name: cfg.name.clone(),
                width: cfg.width,
                height: cfg.height,
                serial_num: cfg.serial_num,
                display_id,
                active,
                created_at_unix: now,
                handle,
            });
        }
        *self.standalone_virtual_displays.lock().unwrap() = restored;
    }

    /// True if at least one standalone virtual display is currently active (OS display online).
    pub fn has_standalone_virtual_displays(&self) -> bool {
        self.standalone_virtual_displays
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.active && e.handle.is_some())
    }

    /// Create a standalone virtual display and activate it immediately (default).
    pub fn create_standalone_virtual_display(
        &self,
        raw_name: &str,
        width: u32,
        height: u32,
    ) -> Result<StandaloneVirtualDisplayInfo> {
        self.create_standalone_virtual_display_with_active(raw_name, width, height, true)
    }

    /// Create a standalone virtual display with a stable persisted EDID `serial_num`, optionally
    /// activating it immediately (`activate = true`) or saving it in inactive standby (`activate = false`).
    pub fn create_standalone_virtual_display_with_active(
        &self,
        raw_name: &str,
        width: u32,
        height: u32,
        activate: bool,
    ) -> Result<StandaloneVirtualDisplayInfo> {
        if !self.backend.supports_virtual_display() {
            return Err(anyhow!("当前平台不支持创建独立虚拟屏（仅 macOS 支持）"));
        }
        let (w, h) = if width >= 320 && height >= 240 {
            (width.clamp(320, 3840) & !1, height.clamp(240, 2160) & !1)
        } else {
            self.resolve_host_main_dimensions()
        };
        let _op = self.virtual_display_op_lock.lock().unwrap();
        let (shutdown_epoch, seq, serial_num) = {
            let list = self.standalone_virtual_displays.lock().unwrap();
            if list.len() >= MAX_STANDALONE_VIRTUAL_DISPLAYS {
                return Err(anyhow!(
                    "独立虚拟屏数量已达上限（最多 {MAX_STANDALONE_VIRTUAL_DISPLAYS} 块）"
                ));
            }
            let seq = self.next_virtual_display_id.fetch_add(1, Ordering::AcqRel);
            let mut serial_num = 0x4944_8000u32.wrapping_add((seq as u32) & 0x7FFF);
            while serial_num == 0 || list.iter().any(|e| e.serial_num == serial_num) {
                serial_num = 0x4944_8000u32
                    .wrapping_add((serial_num.wrapping_sub(0x4944_8000u32).wrapping_add(1)) & 0x7FFF);
            }
            (
                self.virtual_display_shutdown_epoch.load(Ordering::Acquire),
                seq,
                serial_num,
            )
        };
        let name = sanitize_virtual_display_name(raw_name, seq);

        let (handle_opt, display_id, is_active) = if activate {
            let h = self
                .backend
                .create_standalone_virtual_display(&name, w, h, serial_num)?;
            let did = h.display_id();
            (Some(h), did, true)
        } else {
            (None, 0, false)
        };
        let created_at_unix = unix_now_secs();
        let info_out = StandaloneVirtualDisplayInfo {
            id: seq,
            name: name.clone(),
            width: w,
            height: h,
            serial_num,
            display_id,
            active: is_active,
            created_at_unix,
        };
        {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            let epoch_changed =
                self.virtual_display_shutdown_epoch.load(Ordering::Acquire) != shutdown_epoch;
            if epoch_changed || list.len() >= MAX_STANDALONE_VIRTUAL_DISPLAYS {
                drop(list);
                if let Some(mut h) = handle_opt {
                    h.stop();
                    drop(h);
                }
                return Err(anyhow!(if epoch_changed {
                    "虚拟屏创建期间触发了全量关闭，已自动清理"
                } else {
                    "独立虚拟屏数量已达上限（最多 4 块）"
                }));
            }
            list.push(StandaloneVirtualDisplayEntry {
                id: seq,
                name: name.clone(),
                width: w,
                height: h,
                serial_num,
                display_id,
                active: is_active,
                created_at_unix,
                handle: handle_opt,
            });
        }
        self.persist_virtual_displays();
        info!(
            "Created standalone virtual display #{seq} '{name}' ({w}x{h}, serial={serial_num:#010x}, active={is_active}, display_id={display_id})"
        );
        self.record_external_activity();
        self.notify_lifecycle_wakeup();
        Ok(info_out)
    }

    /// Activate or deactivate a saved standalone virtual display in-place while keeping its
    /// stable `id`, `name`, dimensions, and EDID `serial_num` so macOS WindowServer restores
    /// monitor arrangement and window positions automatically upon re-activation.
    pub fn set_standalone_virtual_display_active(
        &self,
        id: u64,
        active: bool,
    ) -> Result<StandaloneVirtualDisplayInfo> {
        if active && !self.backend.supports_virtual_display() {
            return Err(anyhow!("当前平台不支持激活独立虚拟屏（仅 macOS 支持）"));
        }
        let _op = self.virtual_display_op_lock.lock().unwrap();
        if active {
            let (name, width, height, serial_num, shutdown_epoch) = {
                let list = self.standalone_virtual_displays.lock().unwrap();
                let Some(entry) = list.iter().find(|e| e.id == id) else {
                    return Err(anyhow!("未找到对应的独立虚拟屏（ID #{id}）"));
                };
                if entry.active && entry.handle.is_some() {
                    return Ok(entry.to_info());
                }
                (
                    entry.name.clone(),
                    entry.width,
                    entry.height,
                    entry.serial_num,
                    self.virtual_display_shutdown_epoch.load(Ordering::Acquire),
                )
            };

            let mut handle = self
                .backend
                .create_standalone_virtual_display(&name, width, height, serial_num)?;
            let display_id = handle.display_id();
            let updated = {
                let mut list = self.standalone_virtual_displays.lock().unwrap();
                let epoch_changed =
                    self.virtual_display_shutdown_epoch.load(Ordering::Acquire) != shutdown_epoch;
                if epoch_changed {
                    drop(list);
                    handle.stop();
                    drop(handle);
                    return Err(anyhow!("虚拟屏激活期间触发了全量关闭，已自动清理"));
                }
                let Some(entry) = list.iter_mut().find(|e| e.id == id) else {
                    drop(list);
                    handle.stop();
                    drop(handle);
                    return Err(anyhow!("未找到对应的独立虚拟屏（ID #{id}）"));
                };
                entry.display_id = display_id;
                entry.active = true;
                entry.handle = Some(handle);
                entry.to_info()
            };
            self.persist_virtual_displays();
            self.bump_screen_label_epoch();
            self.notify_auto_screenshot_wake();
            self.record_external_activity();
            self.notify_lifecycle_wakeup();
            info!(
                "Activated standalone virtual display #{} '{}' ({}x{}, serial={:#010x}, display_id={})",
                updated.id, updated.name, updated.width, updated.height, updated.serial_num, updated.display_id
            );
            Ok(updated)
        } else {
            let (updated, old_handle, old_display_id) = {
                let mut list = self.standalone_virtual_displays.lock().unwrap();
                let Some(entry) = list.iter_mut().find(|e| e.id == id) else {
                    return Err(anyhow!("未找到对应的独立虚拟屏（ID #{id}）"));
                };
                if !entry.active && entry.handle.is_none() {
                    return Ok(entry.to_info());
                }
                let prev_did = entry.display_id;
                let prev_handle = entry.handle.take();
                entry.active = false;
                entry.display_id = 0;
                (entry.to_info(), prev_handle, prev_did)
            };
            info!(
                "Deactivating standalone virtual display #{} '{}' (display_id={}, preserving serial={:#010x})",
                updated.id, updated.name, old_display_id, updated.serial_num
            );
            self.on_standalone_virtual_display_removed(id);
            self.reset_ipad_sessions_targeting(&[format!("vd:{id}")]);
            if let Some(mut h) = old_handle {
                h.stop();
                drop(h);
            }
            self.persist_virtual_displays();
            self.bump_screen_label_epoch();
            self.notify_auto_screenshot_wake();
            self.record_external_activity();
            self.notify_lifecycle_wakeup();
            Ok(updated)
        }
    }

    /// Rename an existing standalone virtual display's label in-place without
    /// destroying the underlying OS display or interrupting active viewers.
    pub fn rename_standalone_virtual_display(
        &self,
        id: u64,
        raw_name: &str,
    ) -> Result<StandaloneVirtualDisplayInfo> {
        let cleaned = crate::user_config::sanitize_single_line(raw_name, 48);
        if cleaned.is_empty() {
            return Err(anyhow!("虚拟屏名称不能为空"));
        }
        let updated = {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            let Some(entry) = list.iter_mut().find(|e| e.id == id) else {
                return Err(anyhow!("未找到对应的独立虚拟屏（ID #{id}）"));
            };
            entry.name = cleaned.clone();
            entry.to_info()
        };
        self.persist_virtual_displays();
        self.bump_screen_label_epoch();
        let target_key = format!("vd:{id}");
        let wakers: Vec<crate::platform::FrameWaker> = {
            let subs = self.web_subscribers.lock().unwrap();
            subs.iter()
                .filter(|s| s.target_screen.as_deref() == Some(target_key.as_str()))
                .map(|s| s.tx.waker())
                .collect()
        };
        for w in wakers {
            w.wake();
        }
        info!(
            "Renamed standalone virtual display #{} -> '{}' (active={}, display_id={})",
            updated.id, updated.name, updated.active, updated.display_id
        );
        self.notify_auto_screenshot_wake();
        self.record_external_activity();
        Ok(updated)
    }

    /// Called strictly OUTSIDE `web_mode_lock` whenever any independent virtual Web capture is
    /// torn down (including normal viewer disconnect, mode switch/rollback, or FollowIpad handover),
    /// so iPads mirroring `"independent"` are never stranded on a destroyed `CGDirectDisplayID`.
    pub fn on_independent_web_capture_stopped(&self) {
        self.reset_ipad_sessions_targeting(&["independent".to_string()]);
        self.notify_auto_screenshot_wake();
    }

    /// Reset any connected iPad sessions currently mirroring one of `target_ids` back to default mode.
    /// MUST NOT be called while holding `self.web_mode_lock` or `self.sessions`.
    pub(super) fn reset_ipad_sessions_targeting(&self, target_ids: &[String]) {
        if target_ids.is_empty() {
            return;
        }
        let affected_ipads: Vec<String> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .filter(|(_, s)| {
                    s.target_screen.as_deref().is_some_and(|cur| {
                        target_ids.iter().any(|tid| cur.eq_ignore_ascii_case(tid))
                    })
                })
                .map(|(k, _)| k.clone())
                .collect()
        };
        for ipad_key in affected_ipads {
            let _ = self.set_ipad_session_target_screen(&ipad_key, None);
        }
    }

    /// Permanently destroy a standalone virtual display (and remove its persisted profile).
    pub fn remove_standalone_virtual_display(&self, id: u64) -> bool {
        let _op = self.virtual_display_op_lock.lock().unwrap();
        let removed = {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            list.iter().position(|e| e.id == id).map(|pos| list.remove(pos))
        };
        if let Some(mut entry) = removed {
            info!(
                "Destroying standalone virtual display #{} '{}' (active={}, display_id={})",
                entry.id, entry.name, entry.active, entry.display_id
            );
            // Tear down any on-demand Web viewer capture and reset any iPad session mirroring this
            // virtual display BEFORE destroying the underlying CGVirtualDisplay handle.
            self.on_standalone_virtual_display_removed(entry.id);
            self.reset_ipad_sessions_targeting(&[format!("vd:{}", entry.id)]);
            if let Some(mut h) = entry.handle.take() {
                h.stop();
                drop(h);
            }
            drop(entry);
            self.persist_virtual_displays();
            self.notify_auto_screenshot_wake();
            self.record_external_activity();
            true
        } else {
            false
        }
    }

    /// Tear down all active OS standalone virtual display handles cleanly during process shutdown
    /// without erasing their persisted YAML profiles so next startup can restore them.
    pub fn shutdown_all_virtual_displays(&self) {
        let _op = self.virtual_display_op_lock.lock().unwrap();
        let handles_to_stop: Vec<(u64, Box<dyn StandaloneVirtualDisplayHandle>)> = {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            self.virtual_display_shutdown_epoch
                .fetch_add(1, Ordering::AcqRel);
            let mut out = Vec::new();
            for entry in list.iter_mut() {
                entry.active = false;
                entry.display_id = 0;
                if let Some(h) = entry.handle.take() {
                    out.push((entry.id, h));
                }
            }
            out
        };
        for (vd_id, mut h) in handles_to_stop {
            self.on_standalone_virtual_display_removed(vd_id);
            h.stop();
            drop(h);
        }
    }

    /// Enumerate all currently available target screens (Main, ephemeral virtual displays, connected iPads, standalone Web screen).
    pub fn list_target_screens(&self) -> Vec<ScreenTargetInfo> {
        let mut out = Vec::new();
        let mut seen_display_ids = HashSet::new();

        let main_id = self.backend.main_display_id();
        if main_id != 0 {
            let (x, y, w, h) = self
                .backend
                .display_bounds(main_id)
                .unwrap_or((0, 0, 0, 0));
            seen_display_ids.insert(main_id);
            out.push(ScreenTargetInfo {
                id: "main".to_string(),
                kind: "main".to_string(),
                name: "电脑主屏幕".to_string(),
                display_id: main_id,
                x,
                y,
                width: w,
                height: h,
                is_main: true,
                device_fingerprint: None,
            });
        }

        let vds = self.list_standalone_virtual_displays();
        for vd in vds {
            if vd.display_id == 0 || !seen_display_ids.insert(vd.display_id) {
                continue;
            }
            let (x, y, w, h) = self
                .backend
                .display_bounds(vd.display_id)
                .unwrap_or((0, 0, vd.width, vd.height));
            out.push(ScreenTargetInfo {
                id: format!("vd:{}", vd.id),
                kind: "virtual".to_string(),
                name: vd.name,
                display_id: vd.display_id,
                x,
                y,
                width: w,
                height: h,
                is_main: false,
                device_fingerprint: None,
            });
        }

        let mut ipad_caps: Vec<(u64, String, Option<String>, super::flow_control::SharedCaptureHandle)> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .filter_map(|(k, s)| {
                    // Only list iPads that actually own a virtual extended display; mirroring
                    // iPads (or Linux/Windows physical-monitor captures) never shadow real displays.
                    let cap = s.capture.as_ref().filter(|c| c.owns_virtual_display)?;
                    let name = s
                        .handshake
                        .as_ref()
                        .map(|h| h.name.trim())
                        .filter(|n| !n.is_empty())
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| k.clone());
                    Some((s.id, name, s.fingerprint.clone(), cap.handle.clone()))
                })
                .collect()
        };
        ipad_caps.sort_by_key(|(id, _, _, _)| *id);
        for (_, name, fp, hdl) in ipad_caps {
            let (did, handle_bounds) = hdl
                .lock()
                .ok()
                .map(|g| (g.display_id().unwrap_or(0), g.display_bounds()))
                .unwrap_or((0, None));
            if did == 0 || !seen_display_ids.insert(did) {
                continue;
            }
            let (x, y, w, h) = self
                .backend
                .display_bounds(did)
                .or(handle_bounds)
                .unwrap_or((0, 0, 0, 0));
            out.push(ScreenTargetInfo {
                id: format!(
                    "ipad:{}",
                    fp.as_deref()
                        .map(|f| f.to_ascii_lowercase())
                        .unwrap_or_else(|| name.clone())
                ),
                kind: "ipad".to_string(),
                name,
                display_id: did,
                x,
                y,
                width: w,
                height: h,
                is_main: false,
                device_fingerprint: fp,
            });
        }

        let web_hdl = self
            .standalone_web_capture
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .filter(|c| c.owns_virtual_display)
                    .map(|c| c.handle.clone())
            })
            .or_else(|| {
                self.custom_web_captures.lock().ok().and_then(|m| {
                    m.get("independent")
                        .filter(|c| c.owns_virtual_display)
                        .map(|c| c.handle.clone())
                })
            });
        if let Some(hdl) = web_hdl {
            let (did, handle_bounds) = hdl
                .lock()
                .ok()
                .map(|g| (g.display_id().unwrap_or(0), g.display_bounds()))
                .unwrap_or((0, None));
            if did != 0 && seen_display_ids.insert(did) {
                let (x, y, w, h) = self
                    .backend
                    .display_bounds(did)
                    .or(handle_bounds)
                    .unwrap_or((0, 0, 0, 0));
                out.push(ScreenTargetInfo {
                    id: "independent".to_string(),
                    kind: "web".to_string(),
                    name: "独立网页副屏".to_string(),
                    display_id: did,
                    x,
                    y,
                    width: w,
                    height: h,
                    is_main: false,
                    device_fingerprint: None,
                });
            }
        }

        for (did, name, x, y, w, h) in self.backend.list_additional_displays() {
            if did == 0 || !seen_display_ids.insert(did) {
                continue;
            }
            out.push(ScreenTargetInfo {
                id: format!("display:{did}"),
                kind: "display".to_string(),
                name,
                display_id: did,
                x,
                y,
                width: w,
                height: h,
                is_main: false,
                device_fingerprint: None,
            });
        }

        out
    }
}
