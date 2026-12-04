use super::flow_control::{ActiveCapture, SharedCaptureHandle};
use super::{unix_now_secs, ClientSession, SessionRegistry};
use crate::platform::{DisplayBackend, StandaloneVirtualDisplayHandle};
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing::info;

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
            .find(|v| v.id == vd_id)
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
    pub display_id: u32,
    pub created_at_unix: u64,
    pub handle: Box<dyn StandaloneVirtualDisplayHandle>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StandaloneVirtualDisplayInfo {
    pub id: u64,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub display_id: u32,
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
            .map(|e| StandaloneVirtualDisplayInfo {
                id: e.id,
                name: e.name.clone(),
                width: e.width,
                height: e.height,
                display_id: e.display_id,
                created_at_unix: e.created_at_unix,
            })
            .collect()
    }

    pub fn has_standalone_virtual_displays(&self) -> bool {
        !self.standalone_virtual_displays.lock().unwrap().is_empty()
    }

    /// Create an ephemeral zero-encode standalone virtual display (destroyed on manual removal or process exit).
    pub fn create_standalone_virtual_display(
        &self,
        raw_name: &str,
        width: u32,
        height: u32,
    ) -> Result<StandaloneVirtualDisplayInfo> {
        if !self.backend.supports_virtual_display() {
            return Err(anyhow!("当前平台不支持创建独立虚拟屏（仅 macOS 支持）"));
        }
        let (w, h) = if width >= 320 && height >= 240 {
            (width.clamp(320, 3840) & !1, height.clamp(240, 2160) & !1)
        } else {
            self.resolve_host_main_dimensions()
        };
        let shutdown_epoch = {
            let list = self.standalone_virtual_displays.lock().unwrap();
            if list.len() >= MAX_STANDALONE_VIRTUAL_DISPLAYS {
                return Err(anyhow!(
                    "临时虚拟屏数量已达上限（最多 {MAX_STANDALONE_VIRTUAL_DISPLAYS} 块）"
                ));
            }
            self.virtual_display_shutdown_epoch.load(Ordering::Acquire)
        };
        let seq = self
            .next_virtual_display_id
            .fetch_add(1, Ordering::AcqRel);
        let name = sanitize_virtual_display_name(raw_name, seq);
        let serial_num = 0x4944_8000u32.wrapping_add((seq as u32) & 0x7FFF);

        let mut handle = self
            .backend
            .create_standalone_virtual_display(&name, w, h, serial_num)?;
        let display_id = handle.display_id();
        let created_at_unix = unix_now_secs();
        let info_out = StandaloneVirtualDisplayInfo {
            id: seq,
            name: name.clone(),
            width: w,
            height: h,
            display_id,
            created_at_unix,
        };
        {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            let epoch_changed =
                self.virtual_display_shutdown_epoch.load(Ordering::Acquire) != shutdown_epoch;
            if epoch_changed || list.len() >= MAX_STANDALONE_VIRTUAL_DISPLAYS {
                drop(list);
                handle.stop();
                drop(handle);
                return Err(anyhow!(if epoch_changed {
                    "临时虚拟屏创建期间触发了全量关闭，已自动清理"
                } else {
                    "临时虚拟屏数量已达上限（最多 4 块）"
                }));
            }
            list.push(StandaloneVirtualDisplayEntry {
                id: seq,
                name: name.clone(),
                width: w,
                height: h,
                display_id,
                created_at_unix,
                handle,
            });
        }
        info!("Created ephemeral standalone virtual display #{seq} '{name}' ({w}x{h}, display_id={display_id})");
        self.record_external_activity();
        self.notify_lifecycle_wakeup();
        Ok(info_out)
    }

    /// Rename an existing ephemeral standalone virtual display's label in-place without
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
                return Err(anyhow!("未找到对应的临时虚拟屏（ID #{id}）"));
            };
            entry.name = cleaned.clone();
            StandaloneVirtualDisplayInfo {
                id: entry.id,
                name: entry.name.clone(),
                width: entry.width,
                height: entry.height,
                display_id: entry.display_id,
                created_at_unix: entry.created_at_unix,
            }
        };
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
            "Renamed ephemeral standalone virtual display #{} -> '{}' (display_id={})",
            updated.id, updated.name, updated.display_id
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

    /// Destroy an ephemeral standalone virtual display by its runtime ID.
    pub fn remove_standalone_virtual_display(&self, id: u64) -> bool {
        let removed = {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            list.iter().position(|e| e.id == id).map(|pos| list.remove(pos))
        };
        if let Some(mut entry) = removed {
            info!(
                "Destroying ephemeral standalone virtual display #{} '{}' (display_id={})",
                entry.id, entry.name, entry.display_id
            );
            // Tear down any on-demand Web viewer capture and reset any iPad session mirroring this
            // virtual display BEFORE destroying the underlying CGVirtualDisplay handle.
            self.on_standalone_virtual_display_removed(entry.id);
            self.reset_ipad_sessions_targeting(&[format!("vd:{}", entry.id)]);
            entry.handle.stop();
            drop(entry);
            self.notify_auto_screenshot_wake();
            self.record_external_activity();
            true
        } else {
            false
        }
    }

    /// Destroy all ephemeral standalone virtual displays cleanly during process shutdown.
    pub fn shutdown_all_virtual_displays(&self) {
        let entries: Vec<StandaloneVirtualDisplayEntry> = {
            let mut list = self.standalone_virtual_displays.lock().unwrap();
            self.virtual_display_shutdown_epoch
                .fetch_add(1, Ordering::AcqRel);
            std::mem::take(&mut *list)
        };
        for mut entry in entries {
            self.on_standalone_virtual_display_removed(entry.id);
            entry.handle.stop();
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
