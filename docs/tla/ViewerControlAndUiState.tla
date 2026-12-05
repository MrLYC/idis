---------------------- MODULE ViewerControlAndUiState ----------------------
(*
  Formal TLA+ model of the Web Viewer (`src/web/viewer.html`) remote-control vs.
  page-zoom/pan mutual exclusion state machine, single-window view-only guard,
  mobile keyboard dock / fullscreen HUD non-overlap layout, and Escape key
  behavior consistency.

  Code correspondence:
    - `src/web/viewer.html`:
        `isRemoteControlActive()`, `syncControlUiState()`, `resetViewZoom()`,
        `setMobileKbdDockPos()`, `applyFsHudDockAvoidance()`,
        `keydown` Escape handling, `pointerdown` / `wheel` / pinch guards
    - `src/session/web_screen.rs`:
        Single-window sharing forces view-only (`can_control = false`)
    - `AGENTS.md` §1 (Mobile Viewer Soft Keyboard & Control/Page-Gesture Mutual Exclusion)

  Guards Invariants: UX-1 (Control/Zoom Mutual Exclusion), UX-2 (Single-Window View-Only),
                     UX-3 (Mobile Keyboard Dock / HUD Non-Overlap), UX-4 (Honest Esc Behavior).
*)

EXTENDS Naturals

ZoomLevels == {100, 200}
DockPositions == {"bottom", "top"}

VARIABLES
    host_allow_input,       \* Global host allow_input setting
    server_can_control,     \* This viewer session currently holds control permission
    pinned_controller,      \* Trusted device pinned auto-control flag
    local_control_paused,   \* User clicked "缩放浏览" to temporarily pause control
    is_single_window,       \* Viewer is currently viewing a single window (always view-only)
    zoom_scale,             \* Current page zoom scale (100 = 100%, 200 = zoomed in)
    pan_offset,             \* Current page pan offset (0 = centered, 1 = panned)
    kbd_dock_open,          \* #mobileKbdDock visible
    kbd_dock_pos,           \* "bottom" | "top"
    hud_anchor,             \* Fullscreen #fsHud anchor ("top" | "bottom")
    esc_hint_shown          \* Whether #fsBtnExit displays "(Esc)" shortcut hint

vars == <<
    host_allow_input, server_can_control, pinned_controller, local_control_paused,
    is_single_window, zoom_scale, pan_offset,
    kbd_dock_open, kbd_dock_pos, hud_anchor, esc_hint_shown
>>

IsRemoteControlActive(allow_in, can_ctrl, paused, single_win) ==
    allow_in /\ can_ctrl /\ ~paused /\ ~single_win

CurrentControlActive ==
    IsRemoteControlActive(host_allow_input, server_can_control, local_control_paused, is_single_window)

TypeOK ==
    /\ host_allow_input \in BOOLEAN
    /\ server_can_control \in BOOLEAN
    /\ pinned_controller \in BOOLEAN
    /\ local_control_paused \in BOOLEAN
    /\ is_single_window \in BOOLEAN
    /\ zoom_scale \in ZoomLevels
    /\ pan_offset \in {0, 1}
    /\ kbd_dock_open \in BOOLEAN
    /\ kbd_dock_pos \in DockPositions
    /\ hud_anchor \in DockPositions
    /\ esc_hint_shown \in BOOLEAN

Init ==
    /\ host_allow_input = FALSE
    /\ server_can_control = FALSE
    /\ pinned_controller \in BOOLEAN
    /\ local_control_paused = FALSE
    /\ is_single_window = FALSE
    /\ zoom_scale = 100
    /\ pan_offset = 0
    /\ kbd_dock_open = FALSE
    /\ kbd_dock_pos = "bottom"
    /\ hud_anchor = "top"
    /\ esc_hint_shown = TRUE

\* Helper: synchronize derived zoom reset & Escape hint whenever control activation changes.
SyncControlSideEffects(next_allow, next_can, next_paused, next_single) ==
    LET next_active == IsRemoteControlActive(next_allow, next_can, next_paused, next_single) IN
    /\ IF next_active THEN
           /\ zoom_scale' = 100
           /\ pan_offset' = 0
       ELSE
           /\ UNCHANGED <<zoom_scale, pan_offset>>
    /\ esc_hint_shown' = ~next_active

\* 1. Host toggles global allow_input.
ToggleHostAllowInput ==
    /\ LET next_allow == ~host_allow_input IN
       /\ host_allow_input' = next_allow
       /\ SyncControlSideEffects(next_allow, server_can_control, local_control_paused, is_single_window)
    /\ UNCHANGED <<server_can_control, pinned_controller, local_control_paused,
                   is_single_window, kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 2. Admin grants remote control (rejected when viewing a single window).
GrantServerControl ==
    /\ ~is_single_window
    /\ ~server_can_control
    /\ server_can_control' = TRUE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, TRUE, FALSE, is_single_window)
    /\ UNCHANGED <<host_allow_input, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 3. Admin or viewer revokes control.
RevokeServerControl ==
    /\ server_can_control
    /\ server_can_control' = FALSE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, FALSE, FALSE, is_single_window)
    /\ UNCHANGED <<host_allow_input, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 4. Viewer switches segmented mode switch ("缩放浏览" <-> "远程控屏").
ViewerToggleModeSwitch ==
    /\ host_allow_input
    /\ ~is_single_window
    /\ IF pinned_controller THEN
           \* Pinned controller toggles server_can_control directly via WS.
           LET next_can == ~server_can_control IN
           /\ server_can_control' = next_can
           /\ local_control_paused' = FALSE
           /\ SyncControlSideEffects(host_allow_input, next_can, FALSE, is_single_window)
       ELSE
           \* Temporary controller toggles local pause without losing server grant.
           /\ server_can_control
           /\ LET next_paused == ~local_control_paused IN
              /\ local_control_paused' = next_paused
              /\ server_can_control' = server_can_control
              /\ SyncControlSideEffects(host_allow_input, server_can_control, next_paused, is_single_window)
    /\ UNCHANGED <<host_allow_input, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 5. Admin pushes a single window to this viewer: forces view-only & revokes control.
SwitchToSingleWindow ==
    /\ ~is_single_window
    /\ is_single_window' = TRUE
    /\ server_can_control' = FALSE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, FALSE, FALSE, TRUE)
    /\ UNCHANGED <<host_allow_input, pinned_controller, kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 6. Admin restores viewer from single window back to display screen.
SwitchToDisplayScreen ==
    /\ is_single_window
    /\ is_single_window' = FALSE
    /\ SyncControlSideEffects(host_allow_input, server_can_control, local_control_paused, FALSE)
    /\ UNCHANGED <<host_allow_input, server_can_control, pinned_controller, local_control_paused,
                   kbd_dock_open, kbd_dock_pos, hud_anchor>>

\* 7. Page zoom / pan gesture (strictly gated on ~CurrentControlActive).
UserZoomOrPan ==
    /\ ~CurrentControlActive
    /\ zoom_scale' \in ZoomLevels
    /\ pan_offset' = IF zoom_scale' = 100 THEN 0 ELSE 1
    /\ UNCHANGED <<host_allow_input, server_can_control, pinned_controller, local_control_paused,
                   is_single_window, kbd_dock_open, kbd_dock_pos, hud_anchor, esc_hint_shown>>

\* 8. Mobile keyboard dock open/close and top/bottom reposition with automatic HUD avoidance.
ToggleKbdDock ==
    /\ LET next_open == ~kbd_dock_open IN
       /\ kbd_dock_open' = next_open
       /\ hud_anchor' = IF next_open /\ kbd_dock_pos = "top" THEN "bottom" ELSE "top"
    /\ UNCHANGED <<host_allow_input, server_can_control, pinned_controller, local_control_paused,
                   is_single_window, zoom_scale, pan_offset, kbd_dock_pos, esc_hint_shown>>

MoveKbdDock ==
    /\ kbd_dock_open
    /\ LET next_pos == IF kbd_dock_pos = "bottom" THEN "top" ELSE "bottom" IN
       /\ kbd_dock_pos' = next_pos
       /\ hud_anchor' = IF next_pos = "top" THEN "bottom" ELSE "top"
    /\ UNCHANGED <<host_allow_input, server_can_control, pinned_controller, local_control_paused,
                   is_single_window, zoom_scale, pan_offset, kbd_dock_open, esc_hint_shown>>

Next ==
    \/ ToggleHostAllowInput
    \/ GrantServerControl
    \/ RevokeServerControl
    \/ ViewerToggleModeSwitch
    \/ SwitchToSingleWindow
    \/ SwitchToDisplayScreen
    \/ UserZoomOrPan
    \/ ToggleKbdDock
    \/ MoveKbdDock

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* UX-1: Remote control mode and page zoom/pan are STRICTLY mutually exclusive.
ControlAndZoomMutuallyExclusive ==
    CurrentControlActive => (zoom_scale = 100 /\ pan_offset = 0)

\* UX-2: Single-window viewing is ALWAYS strictly view-only.
SingleWindowNeverControllable ==
    is_single_window => (~server_can_control /\ ~CurrentControlActive)

\* UX-3: When mobile keyboard dock is open at the top, fullscreen HUD MUST anchor to the bottom
\* so the dock (z-index 10002) NEVER covers the fullscreen HUD (z-index 10001).
HudAndKbdDockNeverOverlap ==
    (kbd_dock_open /\ kbd_dock_pos = "top") => (hud_anchor = "bottom")

\* UX-4: The "(Esc)" shortcut hint on Exit Fullscreen is ONLY shown when Escape actually exits
\* fullscreen locally (never misleadingly shown when remote control forwards Escape to the host).
EscHintMatchesLocalExitBehavior ==
    esc_hint_shown <=> ~CurrentControlActive

=============================================================================
