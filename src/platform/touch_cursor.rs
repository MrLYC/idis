pub const TOUCH_RESTORE_DELAY_MS: u64 = 45;
pub const TOUCH_POSITION_TOLERANCE_PX: i32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchRestorePoint {
    pub x: i32,
    pub y: i32,
    pub generation: u64,
}

#[derive(Debug, Default)]
pub struct TouchCursorAnchor {
    anchor: Option<(i32, i32)>,
    last_injected: Option<(i32, i32)>,
    generation: u64,
    button_down: bool,
}

impl TouchCursorAnchor {
    pub fn begin_contact(&mut self, live: Option<(i32, i32)>) -> Option<(i32, i32)> {
        if self.anchor.is_none() {
            self.anchor = live;
        }
        self.button_down = true;
        self.generation = self.generation.wrapping_add(1);
        self.anchor
    }

    pub fn note_injected(&mut self, injected: (i32, i32)) {
        self.last_injected = Some(injected);
    }

    pub fn note_physical_position(&mut self, live: (i32, i32), tolerance_px: i32) -> bool {
        if self.anchor.is_none() {
            return true;
        }
        if self.last_injected.is_some_and(|inj| point_near(live, inj, tolerance_px)) {
            return true;
        }
        self.reset();
        false
    }

    pub fn end_contact(&mut self, injected: (i32, i32)) -> Option<TouchRestorePoint> {
        self.button_down = false;
        self.last_injected = Some(injected);
        self.anchor.map(|(x, y)| TouchRestorePoint {
            x,
            y,
            generation: self.generation,
        })
    }

    pub fn take_restore_if_unchanged(
        &mut self,
        live: Option<(i32, i32)>,
        generation: u64,
        tolerance_px: i32,
    ) -> Option<(i32, i32)> {
        if self.button_down || self.generation != generation {
            return None;
        }
        let origin = self.anchor?;
        let Some(pos) = live else {
            self.reset();
            return None;
        };
        if !self
            .last_injected
            .is_some_and(|inj| point_near(pos, inj, tolerance_px))
        {
            self.reset();
            return None;
        }
        Some(origin)
    }

    pub fn has_pending_restore(&self) -> bool {
        self.anchor.is_some() && !self.button_down
    }

    pub fn cancel(&mut self) {
        self.reset();
    }

    fn reset(&mut self) {
        self.anchor = None;
        self.last_injected = None;
        self.button_down = false;
        self.generation = self.generation.wrapping_add(1);
    }
}

use crate::config::CaptureRect;

pub fn point_in_rect((px, py): (i32, i32), rect: CaptureRect) -> bool {
    rect.width > 0
        && rect.height > 0
        && px >= rect.x
        && py >= rect.y
        && px < rect.x.saturating_add(rect.width as i32)
        && py < rect.y.saturating_add(rect.height as i32)
}

fn point_near((ax, ay): (i32, i32), (bx, by): (i32, i32), tolerance_px: i32) -> bool {
    (ax as i64 - bx as i64).abs() <= tolerance_px.max(0) as i64
        && (ay as i64 - by as i64).abs() <= tolerance_px.max(0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap(anchor: &mut TouchCursorAnchor, live: (i32, i32), tap_pt: (i32, i32)) -> TouchRestorePoint {
        anchor.begin_contact(Some(live)).unwrap();
        anchor.note_injected(tap_pt);
        anchor.end_contact(tap_pt).unwrap()
    }

    #[test]
    fn display_rect_contains_handles_negative_origins() {
        let ipad = CaptureRect { x: -1024, y: -768, width: 1024, height: 768 };
        assert!(super::point_in_rect((-1024, -768), ipad));
        assert!(super::point_in_rect((-1, -1), ipad));
        assert!(!super::point_in_rect((0, 0), ipad));
        assert!(!super::point_in_rect((-1025, 0), ipad));
    }

    #[test]
    fn cursor_on_main_display_tap_restores_exact_main_coordinates() {
        let mut anchor = TouchCursorAnchor::default();
        let req = tap(&mut anchor, (420, 315), (2100, 640));
        assert_eq!((req.x, req.y), (420, 315));
        let restored = anchor
            .take_restore_if_unchanged(Some((2100, 640)), req.generation, TOUCH_POSITION_TOLERANCE_PX);
        assert_eq!(restored, Some((420, 315)));
    }

    #[test]
    fn cursor_already_on_ipad_display_with_offsets_stays_at_exact_pre_tap_point() {
        let layouts = [
            ("right", CaptureRect { x: 1440, y: 0, width: 1024, height: 768 }, (1700, 400), (1900, 500)),
            ("left-negative", CaptureRect { x: -1024, y: -200, width: 1024, height: 768 }, (-800, 100), (-600, 250)),
            ("above-negative", CaptureRect { x: 200, y: -768, width: 1024, height: 768 }, (500, -300), (700, -120)),
            ("below", CaptureRect { x: -1024, y: 900, width: 1024, height: 768 }, (-400, 1200), (-200, 1400)),
        ];
        for (name, ipad, pre_tap, tap_pt) in layouts {
            assert!(super::point_in_rect(pre_tap, ipad), "{name}: pre-tap on iPad");
            assert!(super::point_in_rect(tap_pt, ipad), "{name}: tap on iPad");
            let mut anchor = TouchCursorAnchor::default();
            anchor.begin_contact(Some(pre_tap)).unwrap();
            anchor.note_injected(tap_pt);
            let req = anchor.end_contact(tap_pt).unwrap();
            assert_eq!((req.x, req.y), pre_tap, "{name}: anchor must be exact pre-tap point on iPad");
            let restored = anchor
                .take_restore_if_unchanged(Some(tap_pt), req.generation, TOUCH_POSITION_TOLERANCE_PX);
            assert_eq!(restored, Some(pre_tap), "{name}: must stay on iPad at pre-tap point");
        }
    }

    #[test]
    fn rapid_double_tap_preserves_original_physical_anchor() {
        let mut anchor = TouchCursorAnchor::default();
        let first = tap(&mut anchor, (300, 400), (2100, 640));
        let second = tap(&mut anchor, (2100, 640), (2200, 680));
        assert_eq!((second.x, second.y), (300, 400));
        assert_ne!(first.generation, second.generation);
        assert_eq!(
            anchor.take_restore_if_unchanged(Some((2100, 640)), first.generation, TOUCH_POSITION_TOLERANCE_PX),
            None,
            "stale restore from tap 1 must be superseded by tap 2"
        );
        assert_eq!(
            anchor.take_restore_if_unchanged(Some((2200, 680)), second.generation, TOUCH_POSITION_TOLERANCE_PX),
            Some((300, 400))
        );

        let third = tap(&mut anchor, (300, 400), (2300, 700));
        assert_eq!((third.x, third.y), (300, 400));
    }

    #[test]
    fn physical_mouse_movement_cancels_pending_restore_even_across_display_edge() {
        let mut anchor = TouchCursorAnchor::default();
        let req = tap(&mut anchor, (1435, 400), (1600, 400));
        assert!(!anchor.note_physical_position((1460, 400), TOUCH_POSITION_TOLERANCE_PX));
        assert_eq!(
            anchor.take_restore_if_unchanged(Some((1460, 400)), req.generation, TOUCH_POSITION_TOLERANCE_PX),
            None,
            "physical move onto iPad must cancel restore instead of snapping back"
        );
    }

    #[test]
    fn hidpi_sendinput_quantization_within_tolerance_still_restores() {
        let mut anchor = TouchCursorAnchor::default();
        anchor.begin_contact(Some((420, 315))).unwrap();
        anchor.note_injected((2100, 640));
        let req = anchor.end_contact((2100, 640)).unwrap();
        assert_eq!(
            anchor.take_restore_if_unchanged(Some((2104, 641)), req.generation, 12),
            Some((420, 315))
        );
    }
}
