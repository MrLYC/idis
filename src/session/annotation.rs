//! Per-screen multi-viewer bidirectional screen annotation store & unique color allocator.
//!
//! - Assigns each connected viewer a collision-free muted distinct signature color from
//!   `ANNOTATION_PALETTE` (slot 0 `#C85C5C` is reserved for the Host / local Mac drawing).
//! - Isolates strokes strictly by canonical `screen_id` (`main`, `display:<id>`, `vd:<id>`,
//!   `ipad:<key>`, `independent`, `window:<wid>`).
//! - Enforces strict DoS/memory bounds (max screens, max strokes, max points per stroke,
//!   validated `#RRGGBB` hex colors, clamped `[0.0, 1.0]` normalized coordinates, and laser TTL).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Muted, low-saturation yet clearly distinguishable 10-hue Chinese traditional palette
/// (index 0 = Host, indices 1..=9 = Viewers).
pub const ANNOTATION_PALETTE: &[&str] = &[
    "#C85C5C", // 0: Host — 茜红 (Madder Dusty Red)
    "#5286B8", // 1: Viewer — 霁蓝 (Sky-After-Rain Porcelain Blue)
    "#5CA684", // 2: Viewer — 竹青 (Bamboo Sage Green)
    "#C79E54", // 3: Viewer — 缃黄 (Pale Silk Ochre)
    "#9170B8", // 4: Viewer — 丁香 (Lilac Dusty Purple)
    "#C26E8E", // 5: Viewer — 海棠 (Crabapple Dusty Rose)
    "#54A8AB", // 6: Viewer — 天青 (Ru-Ware Celadon Teal)
    "#C77B54", // 7: Viewer — 赭石 (Mineral Terracotta)
    "#94AC59", // 8: Viewer — 苔绿 (Moss Olive Green)
    "#6E7BB8", // 9: Viewer — 花青 (Indigo Periwinkle)
];

/// Traditional Chinese names corresponding 1-to-1 with [`ANNOTATION_PALETTE`].
pub const ANNOTATION_PALETTE_NAMES: &[&str] = &[
    "茜红",
    "霁蓝",
    "竹青",
    "缃黄",
    "丁香",
    "海棠",
    "天青",
    "赭石",
    "苔绿",
    "花青",
];

pub fn annotation_color_name(hex: &str) -> Option<&'static str> {
    ANNOTATION_PALETTE
        .iter()
        .position(|c| c.eq_ignore_ascii_case(hex.trim()))
        .and_then(|idx| ANNOTATION_PALETTE_NAMES.get(idx).copied())
}

/// Author ID offset for native iPad App sessions so iPad strokes never collide with
/// Host (`0`) or Web viewer IDs (`1..`).
pub const IPAD_ANNOTATION_AUTHOR_BASE: u64 = 1_000_000_000;

/// Compute the canonical annotation author ID for an iPad session ID.
pub fn ipad_author_id(session_id: u64) -> u64 {
    IPAD_ANNOTATION_AUTHOR_BASE.saturating_add(session_id)
}

pub const HOST_ANNOTATION_COLOR: &str = ANNOTATION_PALETTE[0];
pub const MAX_ANNOTATION_SCREENS: usize = 16;
pub const MAX_PERSISTENT_STROKES_PER_SCREEN: usize = 200;
pub const MAX_LASER_STROKES_PER_SCREEN: usize = 64;
pub const MAX_POINTS_PER_STROKE: usize = 512;
pub const LASER_STROKE_TTL_MS: u64 = 2_800;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Pick the first viewer palette color (slots `1..`) not currently held by another viewer.
/// Falls back to deterministic round-robin when >9 viewers are online simultaneously.
pub fn pick_unique_viewer_color(used_colors: &[&str], viewer_id: u64) -> &'static str {
    for &candidate in &ANNOTATION_PALETTE[1..] {
        if !used_colors
            .iter()
            .any(|u| u.eq_ignore_ascii_case(candidate))
        {
            return candidate;
        }
    }
    let viewer_slots = ANNOTATION_PALETTE.len() - 1;
    ANNOTATION_PALETTE[1 + ((viewer_id as usize) % viewer_slots)]
}

/// Validate a `#RRGGBB` hex color string; falls back to `fallback` if invalid.
pub fn sanitize_hex_color(raw: Option<&str>, fallback: &str) -> String {
    if let Some(s) = raw.map(str::trim) {
        let bytes = s.as_bytes();
        if bytes.len() == 7
            && bytes[0] == b'#'
            && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
        {
            return s.to_ascii_uppercase();
        }
    }
    fallback.to_ascii_uppercase()
}

pub fn clamp_stroke_width(w: f32) -> f32 {
    if w.is_finite() {
        w.clamp(1.5, 18.0)
    } else {
        4.0
    }
}

pub fn clamp_norm_point(x: f32, y: f32) -> Option<[f32; 2]> {
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    Some([x.clamp(0.0, 1.0), y.clamp(0.0, 1.0)])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnotationStroke {
    pub id: u64,
    pub author_id: u64,
    pub author_label: String,
    pub color: String,
    pub width: f32,
    pub laser: bool,
    pub points: Vec<[f32; 2]>,
    pub updated_ms: u64,
    pub finished: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostDrawState {
    pub screen_id: String,
    pub display_id: u32,
    pub color: String,
    pub width: f32,
    pub laser: bool,
    #[serde(skip_serializing)]
    pub active_stroke_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnnotationScreenSummary {
    pub screen_id: String,
    pub stroke_count: usize,
    pub laser_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnnotationAdminSnapshot {
    pub enabled: bool,
    pub native_overlay_supported: bool,
    pub host_hotkeys_supported: bool,
    pub host_draw: Option<HostDrawState>,
    pub screens: Vec<AnnotationScreenSummary>,
    pub total_strokes: usize,
    pub palette: &'static [&'static str],
    pub palette_names: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize)]
pub struct LastHotkeySnapshot {
    pub id: String,
    pub keys: String,
    pub action: String,
    pub detail: Option<String>,
    pub blocked_reason: Option<String>,
    pub triggered_at_unix_ms: u64,
    pub ok: bool,
}

#[derive(Debug)]
pub struct AnnotationStore {
    next_stroke_id: u64,
    version: u64,
    strokes_by_screen: HashMap<String, Vec<AnnotationStroke>>,
    /// Maps `(screen_id, author_id)` -> currently active in-progress stroke ID.
    active_by_author: HashMap<(String, u64), u64>,
    pub host_draw: Option<HostDrawState>,
    pub host_brush_color: String,
    pub host_brush_width: f32,
    pub host_brush_laser: bool,
}

impl Default for AnnotationStore {
    fn default() -> Self {
        Self {
            next_stroke_id: 0,
            version: 1,
            strokes_by_screen: HashMap::new(),
            active_by_author: HashMap::new(),
            host_draw: None,
            host_brush_color: HOST_ANNOTATION_COLOR.to_string(),
            host_brush_width: 4.5,
            host_brush_laser: false,
        }
    }
}

impl AnnotationStore {
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn touch(&mut self) -> u64 {
        self.bump_version();
        self.version
    }

    fn bump_version(&mut self) {
        self.version = self.version.wrapping_add(1).max(1);
    }

    pub fn prune_expired_lasers(&mut self, now_ms: u64) -> Vec<String> {
        let mut changed_screens = Vec::new();
        for (sid, list) in self.strokes_by_screen.iter_mut() {
            let before = list.len();
            list.retain(|s| {
                !s.laser || !s.finished || now_ms.saturating_sub(s.updated_ms) <= LASER_STROKE_TTL_MS
            });
            if list.len() != before {
                changed_screens.push(sid.clone());
            }
        }
        self.strokes_by_screen.retain(|_, v| !v.is_empty());
        if !changed_screens.is_empty() {
            self.bump_version();
        }
        changed_screens
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_stroke(
        &mut self,
        screen_id: &str,
        author_id: u64,
        author_label: &str,
        color: &str,
        width: f32,
        laser: bool,
        x: f32,
        y: f32,
        now_ms: u64,
    ) -> Option<u64> {
        let pt = clamp_norm_point(x, y)?;
        let sid = screen_id.trim();
        if sid.is_empty() {
            return None;
        }
        self.prune_expired_lasers(now_ms);
        if !self.strokes_by_screen.contains_key(sid)
            && self.strokes_by_screen.len() >= MAX_ANNOTATION_SCREENS
        {
            if let Some(evict_key) = self
                .strokes_by_screen
                .iter()
                .min_by_key(|(_, list)| list.last().map(|s| s.updated_ms).unwrap_or(0))
                .map(|(k, _)| k.clone())
            {
                self.strokes_by_screen.remove(&evict_key);
                self.active_by_author.retain(|(s, _), _| s != &evict_key);
            }
        }
        self.next_stroke_id = self.next_stroke_id.wrapping_add(1).max(1);
        let id = self.next_stroke_id;
        let stroke = AnnotationStroke {
            id,
            author_id,
            author_label: author_label.chars().take(40).collect(),
            color: sanitize_hex_color(Some(color), HOST_ANNOTATION_COLOR),
            width: clamp_stroke_width(width),
            laser,
            points: vec![pt],
            updated_ms: now_ms,
            finished: false,
        };
        let list = self.strokes_by_screen.entry(sid.to_string()).or_default();
        // Finish any previous dangling stroke from the same author on this screen.
        if let Some(prev_id) = self.active_by_author.insert((sid.to_string(), author_id), id) {
            if let Some(prev) = list.iter_mut().find(|s| s.id == prev_id) {
                prev.finished = true;
            }
        }
        list.push(stroke);
        Self::enforce_screen_caps(list);
        self.bump_version();
        Some(id)
    }

    pub fn append_points(
        &mut self,
        screen_id: &str,
        author_id: u64,
        pts: &[[f32; 2]],
        now_ms: u64,
    ) -> bool {
        if pts.is_empty() {
            return false;
        }
        let sid = screen_id.trim();
        let Some(&stroke_id) = self.active_by_author.get(&(sid.to_string(), author_id)) else {
            return false;
        };
        let Some(list) = self.strokes_by_screen.get_mut(sid) else {
            return false;
        };
        let Some(stroke) = list.iter_mut().rev().find(|s| s.id == stroke_id) else {
            return false;
        };
        let mut added = false;
        for &[rx, ry] in pts {
            if stroke.points.len() >= MAX_POINTS_PER_STROKE {
                break;
            }
            if let Some(pt) = clamp_norm_point(rx, ry) {
                let skip = stroke.points.last().is_some_and(|last| {
                    (last[0] - pt[0]).abs() < 0.0005 && (last[1] - pt[1]).abs() < 0.0005
                });
                if !skip {
                    stroke.points.push(pt);
                    added = true;
                }
            }
        }
        if added {
            stroke.updated_ms = now_ms;
            self.bump_version();
        }
        added
    }

    pub fn finish_stroke(&mut self, screen_id: &str, author_id: u64, now_ms: u64) -> bool {
        let sid = screen_id.trim();
        let Some(stroke_id) = self.active_by_author.remove(&(sid.to_string(), author_id)) else {
            return false;
        };
        let Some(list) = self.strokes_by_screen.get_mut(sid) else {
            return false;
        };
        if let Some(stroke) = list.iter_mut().rev().find(|s| s.id == stroke_id) {
            stroke.finished = true;
            stroke.updated_ms = now_ms;
            self.bump_version();
            return true;
        }
        false
    }

    pub fn undo_last(&mut self, screen_id: &str, author_id: Option<u64>, now_ms: u64) -> bool {
        self.prune_expired_lasers(now_ms);
        let sid = screen_id.trim();
        let Some(list) = self.strokes_by_screen.get_mut(sid) else {
            return false;
        };
        let pos = list.iter().rposition(|s| {
            !s.laser && author_id.is_none_or(|aid| s.author_id == aid)
        });
        let Some(idx) = pos else {
            return false;
        };
        let removed = list.remove(idx);
        self.active_by_author
            .retain(|(s, _), id| !(s == sid && *id == removed.id));
        if list.is_empty() {
            self.strokes_by_screen.remove(sid);
        }
        self.bump_version();
        true
    }

    /// Clear strokes on `screen_id` (or all screens if `None`).
    /// Returns the list of affected screen IDs so native overlays can be updated.
    pub fn clear(
        &mut self,
        screen_id: Option<&str>,
        author_id: Option<u64>,
    ) -> Vec<String> {
        let mut affected = Vec::new();
        match (screen_id.map(str::trim).filter(|s| !s.is_empty()), author_id) {
            (Some(sid), None) => {
                if self.strokes_by_screen.remove(sid).is_some() {
                    affected.push(sid.to_string());
                }
                self.active_by_author.retain(|(s, _), _| s != sid);
            }
            (Some(sid), Some(aid)) => {
                if let Some(list) = self.strokes_by_screen.get_mut(sid) {
                    let before = list.len();
                    list.retain(|s| s.author_id != aid);
                    if list.len() != before {
                        affected.push(sid.to_string());
                    }
                    if list.is_empty() {
                        self.strokes_by_screen.remove(sid);
                    }
                }
                self.active_by_author
                    .retain(|(s, a), _| !(s == sid && *a == aid));
            }
            (None, None) => {
                affected.extend(self.strokes_by_screen.keys().cloned());
                self.strokes_by_screen.clear();
                self.active_by_author.clear();
            }
            (None, Some(aid)) => {
                for (sid, list) in self.strokes_by_screen.iter_mut() {
                    let before = list.len();
                    list.retain(|s| s.author_id != aid);
                    if list.len() != before {
                        affected.push(sid.clone());
                    }
                }
                self.strokes_by_screen.retain(|_, v| !v.is_empty());
                self.active_by_author.retain(|(_, a), _| *a != aid);
            }
        }
        if !affected.is_empty() {
            self.bump_version();
        }
        affected
    }

    /// Remove all strokes belonging to `author_id` across all screens, also clearing any
    /// in-progress stroke for that author. Bumps `version` if any stroke was removed and
    /// returns `(removed_count, affected_screen_ids)`.
    pub fn clear_by_author(&mut self, author_id: u64) -> (usize, Vec<String>) {
        let mut removed = 0usize;
        let mut affected = Vec::new();
        for (sid, list) in self.strokes_by_screen.iter_mut() {
            let before = list.len();
            list.retain(|st| st.author_id != author_id);
            let diff = before - list.len();
            if diff > 0 {
                removed += diff;
                affected.push(sid.clone());
            }
        }
        self.strokes_by_screen.retain(|_, v| !v.is_empty());
        self.active_by_author.retain(|(_, a), _| *a != author_id);
        if author_id == 0 {
            if let Some(ref mut hd) = self.host_draw {
                hd.active_stroke_id = None;
            }
        }
        affected.sort();
        if removed > 0 {
            self.bump_version();
        }
        (removed, affected)
    }

    /// Count active (non-expired) strokes belonging to `author_id` across all screens.
    pub fn active_stroke_count_for_author(&self, author_id: u64, now_ms: u64) -> usize {
        self.strokes_by_screen
            .values()
            .flat_map(|list| list.iter())
            .filter(|st| {
                st.author_id == author_id
                    && (!st.laser
                        || !st.finished
                        || now_ms.saturating_sub(st.updated_ms) <= LASER_STROKE_TTL_MS)
            })
            .count()
    }

    pub fn strokes_for_screen(&self, screen_id: &str, now_ms: u64) -> Vec<AnnotationStroke> {
        self.strokes_by_screen
            .get(screen_id.trim())
            .map(|list| {
                list.iter()
                    .filter(|s| {
                        !s.laser
                            || !s.finished
                            || now_ms.saturating_sub(s.updated_ms) <= LASER_STROKE_TTL_MS
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn screen_summaries(&self, now_ms: u64) -> (Vec<AnnotationScreenSummary>, usize) {
        let mut out = Vec::new();
        let mut total = 0usize;
        for (sid, list) in &self.strokes_by_screen {
            let mut stroke_count = 0usize;
            let mut laser_count = 0usize;
            for s in list {
                if s.laser {
                    if !s.finished || now_ms.saturating_sub(s.updated_ms) <= LASER_STROKE_TTL_MS {
                        laser_count += 1;
                    }
                } else {
                    stroke_count += 1;
                }
            }
            if stroke_count > 0 || laser_count > 0 {
                total += stroke_count + laser_count;
                out.push(AnnotationScreenSummary {
                    screen_id: sid.clone(),
                    stroke_count,
                    laser_count,
                });
            }
        }
        out.sort_by(|a, b| a.screen_id.cmp(&b.screen_id));
        (out, total)
    }

    fn enforce_screen_caps(list: &mut Vec<AnnotationStroke>) {
        let mut persistent = list.iter().filter(|s| !s.laser).count();
        if persistent > MAX_PERSISTENT_STROKES_PER_SCREEN {
            let drop_n = persistent - MAX_PERSISTENT_STROKES_PER_SCREEN;
            let mut dropped = 0usize;
            list.retain(|s| {
                if !s.laser && dropped < drop_n {
                    dropped += 1;
                    false
                } else {
                    true
                }
            });
            persistent -= dropped;
            let _ = persistent;
        }
        let laser = list.iter().filter(|s| s.laser).count();
        if laser > MAX_LASER_STROKES_PER_SCREEN {
            let drop_n = laser - MAX_LASER_STROKES_PER_SCREEN;
            let mut dropped = 0usize;
            list.retain(|s| {
                if s.laser && dropped < drop_n {
                    dropped += 1;
                    false
                } else {
                    true
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_viewer_color_allocator_assigns_distinct_colors_and_recycles() {
        assert_eq!(ANNOTATION_PALETTE.len(), ANNOTATION_PALETTE_NAMES.len());
        assert_eq!(annotation_color_name(HOST_ANNOTATION_COLOR), Some("茜红"));
        for (hex, expected_name) in ANNOTATION_PALETTE.iter().zip(ANNOTATION_PALETTE_NAMES.iter()) {
            assert_eq!(annotation_color_name(hex), Some(*expected_name));
        }
        let c1 = pick_unique_viewer_color(&[], 1);
        assert_eq!(c1, ANNOTATION_PALETTE[1]);
        assert_ne!(c1, HOST_ANNOTATION_COLOR);
        let c2 = pick_unique_viewer_color(&[c1], 2);
        assert_eq!(c2, ANNOTATION_PALETTE[2]);
        let c3 = pick_unique_viewer_color(&[c1, c2], 3);
        assert_eq!(c3, ANNOTATION_PALETTE[3]);
        // Recycling slot 1 when viewer 1 disconnects
        let c4 = pick_unique_viewer_color(&[c2, c3], 4);
        assert_eq!(c4, ANNOTATION_PALETTE[1]);
    }

    #[test]
    fn store_isolates_screens_undoes_per_author_and_expires_lasers() {
        let mut store = AnnotationStore::default();
        let t0 = 10_000u64;
        let s1 = store
            .start_stroke("main", 1, "Phone A", "#5286B8", 4.0, false, 0.1, 0.2, t0)
            .unwrap();
        assert!(s1 > 0);
        assert!(store.append_points("main", 1, &[[0.2, 0.3], [0.3, 0.4]], t0 + 10));
        assert!(store.finish_stroke("main", 1, t0 + 20));

        // Viewer 2 draws on main (different color) and laser on vd:1
        store.start_stroke("main", 2, "Phone B", "#10B981", 5.0, false, 0.5, 0.5, t0 + 30);
        store.finish_stroke("main", 2, t0 + 40);
        store.start_stroke("vd:1", 2, "Phone B", "#10B981", 5.0, true, 0.4, 0.4, t0 + 50);
        store.finish_stroke("vd:1", 2, t0 + 60);

        assert_eq!(store.strokes_for_screen("main", t0 + 100).len(), 2);
        assert_eq!(store.strokes_for_screen("vd:1", t0 + 100).len(), 1);

        // Viewer 1 undo only removes viewer 1's stroke on main
        assert!(store.undo_last("main", Some(1), t0 + 120));
        let rem = store.strokes_for_screen("main", t0 + 120);
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].author_id, 2);

        // Laser expires after TTL while persistent stroke stays
        assert!(store.strokes_for_screen("vd:1", t0 + 60 + LASER_STROKE_TTL_MS + 10).is_empty());
        assert_eq!(store.strokes_for_screen("main", t0 + 60 + LASER_STROKE_TTL_MS + 10).len(), 1);
    }

    #[test]
    fn clear_by_author_and_active_stroke_count_isolate_clients_across_screens() {
        let mut store = AnnotationStore::default();
        let t0 = 20_000u64;
        let ipad_author = ipad_author_id(7);
        let viewer_author = 42u64;

        // Author A (iPad) draws 1 finished + 1 in-progress stroke across 2 screens
        store.start_stroke("main", ipad_author, "Pad", "#5286B8", 4.0, false, 0.1, 0.1, t0);
        store.finish_stroke("main", ipad_author, t0 + 10);
        store.start_stroke("ipad:p1", ipad_author, "Pad", "#5286B8", 4.0, false, 0.2, 0.2, t0 + 20);

        // Author B (Viewer) draws 1 persistent + 1 finished laser stroke
        store.start_stroke("main", viewer_author, "Web", "#5CA684", 4.0, false, 0.5, 0.5, t0 + 30);
        store.finish_stroke("main", viewer_author, t0 + 40);
        store.start_stroke("main", viewer_author, "Web", "#5CA684", 4.0, true, 0.6, 0.6, t0 + 50);
        store.finish_stroke("main", viewer_author, t0 + 60);

        assert_eq!(store.active_stroke_count_for_author(ipad_author, t0 + 100), 2);
        assert_eq!(store.active_stroke_count_for_author(viewer_author, t0 + 100), 2);
        // After laser TTL expires, viewer's active count drops to 1
        assert_eq!(
            store.active_stroke_count_for_author(viewer_author, t0 + 60 + LASER_STROKE_TTL_MS + 5),
            1
        );

        let v_before = store.version();
        let (removed, affected) = store.clear_by_author(ipad_author);
        assert_eq!(removed, 2);
        assert_eq!(affected, vec!["ipad:p1".to_string(), "main".to_string()]);
        assert!(store.version() > v_before);
        assert_eq!(store.active_stroke_count_for_author(ipad_author, t0 + 100), 0);
        // In-progress append for cleared author must fail
        assert!(!store.append_points("ipad:p1", ipad_author, &[[0.3, 0.3]], t0 + 110));
        // Viewer's strokes remain completely untouched
        assert_eq!(store.active_stroke_count_for_author(viewer_author, t0 + 100), 2);

        // Clearing an author with no remaining strokes is a no-op and does not bump version
        let v_after = store.version();
        let (removed_again, aff_again) = store.clear_by_author(ipad_author);
        assert_eq!(removed_again, 0);
        assert!(aff_again.is_empty());
        assert_eq!(store.version(), v_after);
    }
}
