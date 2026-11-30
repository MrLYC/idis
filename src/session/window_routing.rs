use super::SessionRegistry;
use crate::platform::StandaloneVirtualDisplayHandle;
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

pub const MAX_STANDALONE_VIRTUAL_DISPLAYS: usize = 4;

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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_virtual_display_name(raw: &str, seq: u64) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(48)
        .collect();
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
        let w = if width >= 320 {
            width.clamp(320, 3840) & !1
        } else {
            1280
        };
        let h = if height >= 240 {
            height.clamp(240, 2160) & !1
        } else {
            720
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
        Ok(info_out)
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
            // Tear down any on-demand Web viewer capture targeting this virtual display BEFORE
            // destroying the underlying CGVirtualDisplay handle.
            self.on_standalone_virtual_display_removed(entry.id);
            entry.handle.stop();
            drop(entry);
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

        let ipad_caps: Vec<(String, Option<String>, super::flow_control::SharedCaptureHandle)> = {
            let map = self.sessions.lock().unwrap();
            map.iter()
                .filter_map(|(k, s)| {
                    let cap = s.capture.as_ref()?;
                    let name = s
                        .handshake
                        .as_ref()
                        .map(|h| h.name.trim())
                        .filter(|n| !n.is_empty())
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| k.clone());
                    Some((name, s.fingerprint.clone(), cap.handle.clone()))
                })
                .collect()
        };
        for (name, fp, hdl) in ipad_caps {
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
            .and_then(|g| g.as_ref().map(|c| c.handle.clone()));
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
                    id: "web:independent".to_string(),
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
