---------------------- MODULE ViewerControlAndUiState ----------------------
(*
  Formal TLA+ model of the Web Viewer (`web-ui/viewer/src/*.ts` -> `src/web/viewer.html`)
  remote-control vs. page-zoom/pan mutual exclusion state machine, single-window
  view-only guard, left/right edge-snapping draggable fullscreen HUD + mobile
  keyboard dock non-overlap layout, Escape key behavior consistency, 5-layer
  controller-only clipboard sync security gate, and unconditional PiP close reachability.

  Code correspondence:
    - `web-ui/viewer/src/05_control_and_mobile_kbd.ts`:
        `isRemoteControlActive()`, `updateControlUi()`, `resetViewZoom()`,
        `setMobileKeyboardMode()`, `syncFsHudDockAvoidance()`,
        `toggleRemoteControlActive()`
    - `web-ui/viewer/src/07_hud_hotkey_clipboard.ts`:
        `computeSnappedFsHudPos()`, `setFsHudPositionPx()`, `syncFsHudCustomPosition()`,
        `resetFsHudPosition()`, `toggleClipboardDock()`, `closeClipboardDock()`,
        `keydown` Escape handling
    - `src/session/web_screen.rs`:
        Single-window sharing forces view-only (`can_control = false`);
        `assert_web_viewer_clipboard_allowed()` enforces the 5-layer gate
    - `web-ui/src/player/directPipController.mjs` & `web-ui/src/App.tsx`:
        Unconditional close + persistent global `#btnGlobalClosePip`
    - `AGENTS.md` §1 (Mobile Viewer Soft Keyboard & Control/Page-Gesture Mutual Exclusion)

  Guards Invariants:
    UX-1 (ControlAndZoomMutuallyExclusive) : Control mode vs. page zoom/pan strictly mutually exclusive
    UX-2 (SingleWindowNeverControllable)   : Single-window viewing is always strictly view-only
    UX-3 (HudAndKbdDockNeverOverlap)       : Left/right edge-snapped HUD never collides with top notch,
                                             and default auto-positioned HUD flips to bottom whenever
                                             mobile keyboard dock occupies the top edge
    UX-4 (EscHintMatchesLocalExitBehavior) : "(Esc)" hint shown iff Escape exits fullscreen locally
    UX-5 (ClipboardStrictlyControllerOnly) : Clipboard dock & backend gate strictly controller-only & unlocked
    UX-6 (PipCloseAlwaysReachable)         : Active PiP always shows persistent close control; lock closes PiP
*)

EXTENDS Naturals

ZoomLevels == {100, 200}
DockPositions == {"bottom", "top"}
HudEdges == {"left", "right"}
HudVerticalAnchors == {"top", "bottom", "custom"}

VARIABLES
    host_allow_input,       \* Global host allow_input setting
    host_locked,            \* Host screen lock state
    is_preview_only,        \* Ephemeral local preview popup (always read-only)
    server_can_control,     \* This viewer session currently holds control permission
    pinned_controller,      \* Trusted device pinned auto-control flag
    local_control_paused,   \* User clicked "缩放浏览" to temporarily pause control
    is_single_window,       \* Viewer is currently viewing a single window (always view-only)
    zoom_scale,             \* Current page zoom scale (100 = 100%, 200 = zoomed in)
    pan_offset,             \* Current page pan offset (0 = centered, 1 = panned)
    kbd_dock_open,          \* #mobileKbdDock visible
    kbd_dock_pos,           \* "bottom" | "top"
    hud_edge,               \* Left/right snapped horizontal edge ("left" | "right", default "right")
    hud_custom_pos,         \* Whether user dragged #fsHud to a custom edge+Y position (`fsHudCustomPos != null`)
    hud_anchor,             \* Fullscreen #fsHud vertical mode ("top" | "bottom" | "custom")
    esc_hint_shown,         \* Whether #fsBtnExit displays "(Esc)" shortcut hint
    clipboard_dock_open,    \* #clipboardDock visible
    clipboard_sync_allowed, \* Whether backend 5-layer gate currently permits clipboard read/write
    pip_active,             \* Admin/Viewer PiP active or starting
    pip_close_btn_visible   \* Persistent close control (#btnGlobalClosePip / exit button) visible

vars == <<
    host_allow_input, host_locked, is_preview_only, server_can_control,
    pinned_controller, local_control_paused, is_single_window,
    zoom_scale, pan_offset,
    kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor, esc_hint_shown,
    clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible
>>

IsRemoteControlActive(allow_in, locked, preview, can_ctrl, paused, single_win) ==
    allow_in /\ ~locked /\ ~preview /\ can_ctrl /\ ~paused /\ ~single_win

IsClipboardGateOpen(allow_in, locked, preview, can_ctrl, single_win) ==
    allow_in /\ ~locked /\ ~preview /\ can_ctrl /\ ~single_win

CurrentControlActive ==
    IsRemoteControlActive(
        host_allow_input, host_locked, is_preview_only,
        server_can_control, local_control_paused, is_single_window
    )

\* Mirrors `syncFsHudDockAvoidance()` + `applyNormalizedPosToFloatingEl()`.
ComputeHudAnchor(custom, kbd_open, kbd_pos) ==
    IF custom THEN "custom"
    ELSE IF kbd_open /\ kbd_pos = "top" THEN "bottom"
    ELSE "top"

TypeOK ==
    /\ host_allow_input \in BOOLEAN
    /\ host_locked \in BOOLEAN
    /\ is_preview_only \in BOOLEAN
    /\ server_can_control \in BOOLEAN
    /\ pinned_controller \in BOOLEAN
    /\ local_control_paused \in BOOLEAN
    /\ is_single_window \in BOOLEAN
    /\ zoom_scale \in ZoomLevels
    /\ pan_offset \in {0, 1}
    /\ kbd_dock_open \in BOOLEAN
    /\ kbd_dock_pos \in DockPositions
    /\ hud_edge \in HudEdges
    /\ hud_custom_pos \in BOOLEAN
    /\ hud_anchor \in HudVerticalAnchors
    /\ esc_hint_shown \in BOOLEAN
    /\ clipboard_dock_open \in BOOLEAN
    /\ clipboard_sync_allowed \in BOOLEAN
    /\ pip_active \in BOOLEAN
    /\ pip_close_btn_visible \in BOOLEAN

Init ==
    /\ host_allow_input = FALSE
    /\ host_locked = FALSE
    /\ is_preview_only \in BOOLEAN
    /\ server_can_control = FALSE
    /\ pinned_controller \in BOOLEAN
    /\ local_control_paused = FALSE
    /\ is_single_window = FALSE
    /\ zoom_scale = 100
    /\ pan_offset = 0
    /\ kbd_dock_open = FALSE
    /\ kbd_dock_pos = "bottom"
    /\ hud_edge = "right"
    /\ hud_custom_pos = FALSE
    /\ hud_anchor = "top"
    /\ esc_hint_shown = TRUE
    /\ clipboard_dock_open = FALSE
    /\ clipboard_sync_allowed = FALSE
    /\ pip_active = FALSE
    /\ pip_close_btn_visible = FALSE

\* Helper: synchronize derived zoom reset, Escape hint, and clipboard dock/gate whenever control changes.
SyncControlSideEffects(next_allow, next_locked, next_preview, next_can, next_paused, next_single) ==
    LET next_active == IsRemoteControlActive(next_allow, next_locked, next_preview, next_can, next_paused, next_single)
        next_clip_gate == IsClipboardGateOpen(next_allow, next_locked, next_preview, next_can, next_single)
    IN
    /\ IF next_active THEN
           /\ zoom_scale' = 100
           /\ pan_offset' = 0
       ELSE
           /\ UNCHANGED <<zoom_scale, pan_offset>>
    /\ esc_hint_shown' = ~next_active
    /\ clipboard_sync_allowed' = next_clip_gate
    /\ IF ~next_active THEN
           clipboard_dock_open' = FALSE
       ELSE
           UNCHANGED clipboard_dock_open

\* 1. Host toggles global allow_input.
ToggleHostAllowInput ==
    /\ LET next_allow == ~host_allow_input IN
       /\ host_allow_input' = next_allow
       /\ SyncControlSideEffects(next_allow, host_locked, is_preview_only, server_can_control, local_control_paused, is_single_window)
    /\ UNCHANGED <<host_locked, is_preview_only, server_can_control, pinned_controller, local_control_paused,
                   is_single_window, kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 2. Host locks or unlocks screen (lock immediately shuts down clipboard sync & closes PiP).
ToggleHostLock ==
    /\ LET next_locked == ~host_locked IN
       /\ host_locked' = next_locked
       /\ SyncControlSideEffects(host_allow_input, next_locked, is_preview_only, server_can_control, local_control_paused, is_single_window)
       /\ IF next_locked THEN
              /\ pip_active' = FALSE
              /\ pip_close_btn_visible' = FALSE
          ELSE
              /\ UNCHANGED <<pip_active, pip_close_btn_visible>>
    /\ UNCHANGED <<host_allow_input, is_preview_only, server_can_control, pinned_controller, local_control_paused,
                   is_single_window, kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor>>

\* 3. Admin grants remote control (rejected when viewing a single window or preview-only).
GrantServerControl ==
    /\ ~is_single_window
    /\ ~is_preview_only
    /\ ~server_can_control
    /\ server_can_control' = TRUE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, TRUE, FALSE, is_single_window)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 4. Admin or viewer revokes control.
RevokeServerControl ==
    /\ server_can_control
    /\ server_can_control' = FALSE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, FALSE, FALSE, is_single_window)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 5. Viewer switches segmented mode switch ("缩放浏览" <-> "远程控屏").
ViewerToggleModeSwitch ==
    /\ host_allow_input
    /\ ~host_locked
    /\ ~is_preview_only
    /\ ~is_single_window
    /\ IF pinned_controller THEN
           LET next_can == ~server_can_control IN
           /\ server_can_control' = next_can
           /\ local_control_paused' = FALSE
           /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, next_can, FALSE, is_single_window)
       ELSE
           /\ server_can_control
           /\ LET next_paused == ~local_control_paused IN
              /\ local_control_paused' = next_paused
              /\ server_can_control' = server_can_control
              /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, server_can_control, next_paused, is_single_window)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, pinned_controller, is_single_window,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 6. Admin pushes a single window to this viewer: forces view-only & revokes control & closes clipboard.
SwitchToSingleWindow ==
    /\ ~is_single_window
    /\ is_single_window' = TRUE
    /\ server_can_control' = FALSE
    /\ local_control_paused' = FALSE
    /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, FALSE, FALSE, TRUE)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, pinned_controller,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 7. Admin restores viewer from single window back to display screen.
SwitchToDisplayScreen ==
    /\ is_single_window
    /\ is_single_window' = FALSE
    /\ SyncControlSideEffects(host_allow_input, host_locked, is_preview_only, server_can_control, local_control_paused, FALSE)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor,
                   pip_active, pip_close_btn_visible>>

\* 8. Page zoom / pan gesture (strictly gated on ~CurrentControlActive).
UserZoomOrPan ==
    /\ ~CurrentControlActive
    /\ zoom_scale' \in ZoomLevels
    /\ pan_offset' = IF zoom_scale' = 100 THEN 0 ELSE 1
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, kbd_dock_open, kbd_dock_pos,
                   hud_edge, hud_custom_pos, hud_anchor,
                   esc_hint_shown, clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

\* 9. Mobile keyboard dock open/close and top/bottom reposition with automatic HUD avoidance.
ToggleKbdDock ==
    /\ LET next_open == ~kbd_dock_open IN
       /\ kbd_dock_open' = next_open
       /\ hud_anchor' = ComputeHudAnchor(hud_custom_pos, next_open, kbd_dock_pos)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset, kbd_dock_pos,
                   hud_edge, hud_custom_pos,
                   esc_hint_shown, clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

MoveKbdDock ==
    /\ kbd_dock_open
    /\ LET next_pos == IF kbd_dock_pos = "bottom" THEN "top" ELSE "bottom" IN
       /\ kbd_dock_pos' = next_pos
       /\ hud_anchor' = ComputeHudAnchor(hud_custom_pos, kbd_dock_open, next_pos)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset, kbd_dock_open,
                   hud_edge, hud_custom_pos,
                   esc_hint_shown, clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

\* 10. User drags fullscreen HUD and snaps it to the nearest horizontal edge ("left" | "right"),
\*     or double-clicks drag handle to restore default right-edge auto-avoidance (`resetFsHudPosition`).
DragFsHudSnapEdge(edge) ==
    /\ (~hud_custom_pos \/ hud_edge /= edge)
    /\ hud_custom_pos' = TRUE
    /\ hud_edge' = edge
    /\ hud_anchor' = "custom"
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset,
                   kbd_dock_open, kbd_dock_pos,
                   esc_hint_shown, clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

ResetFsHudPosition ==
    /\ (hud_custom_pos \/ hud_edge /= "right")
    /\ hud_custom_pos' = FALSE
    /\ hud_edge' = "right"
    /\ hud_anchor' = ComputeHudAnchor(FALSE, kbd_dock_open, kbd_dock_pos)
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset,
                   kbd_dock_open, kbd_dock_pos,
                   esc_hint_shown, clipboard_dock_open, clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

\* 11. Controller-only explicit clipboard dock toggle.
ToggleClipboardDock ==
    /\ IF clipboard_dock_open THEN
           clipboard_dock_open' = FALSE
       ELSE
           /\ CurrentControlActive
           /\ clipboard_sync_allowed
           /\ clipboard_dock_open' = TRUE
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor, esc_hint_shown,
                   clipboard_sync_allowed, pip_active, pip_close_btn_visible>>

\* 12. PiP start/open & unconditional close (global top-bar close button always visible while active).
OpenPip ==
    /\ ~host_locked
    /\ ~pip_active
    /\ pip_active' = TRUE
    /\ pip_close_btn_visible' = TRUE
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor, esc_hint_shown,
                   clipboard_dock_open, clipboard_sync_allowed>>

ClosePipUnconditional ==
    /\ pip_active
    /\ pip_active' = FALSE
    /\ pip_close_btn_visible' = FALSE
    /\ UNCHANGED <<host_allow_input, host_locked, is_preview_only, server_can_control, pinned_controller,
                   local_control_paused, is_single_window, zoom_scale, pan_offset,
                   kbd_dock_open, kbd_dock_pos, hud_edge, hud_custom_pos, hud_anchor, esc_hint_shown,
                   clipboard_dock_open, clipboard_sync_allowed>>

Next ==
    \/ ToggleHostAllowInput
    \/ ToggleHostLock
    \/ GrantServerControl
    \/ RevokeServerControl
    \/ ViewerToggleModeSwitch
    \/ SwitchToSingleWindow
    \/ SwitchToDisplayScreen
    \/ UserZoomOrPan
    \/ ToggleKbdDock
    \/ MoveKbdDock
    \/ \E e \in HudEdges : DragFsHudSnapEdge(e)
    \/ ResetFsHudPosition
    \/ ToggleClipboardDock
    \/ OpenPip
    \/ ClosePipUnconditional

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* UX-1: Remote control mode and page zoom/pan are STRICTLY mutually exclusive.
ControlAndZoomMutuallyExclusive ==
    CurrentControlActive => (zoom_scale = 100 /\ pan_offset = 0)

\* UX-2: Single-window viewing is ALWAYS strictly view-only.
SingleWindowNeverControllable ==
    is_single_window => (~server_can_control /\ ~CurrentControlActive)

\* UX-3: Fullscreen HUD always snaps to left/right edge (avoiding mobile top-center notch);
\*       in default auto-layout (`~hud_custom_pos`), when mobile keyboard dock is open at the top,
\*       fullscreen HUD MUST anchor to the bottom so the dock NEVER covers the HUD.
HudAndKbdDockNeverOverlap ==
    /\ hud_edge \in HudEdges
    /\ (~hud_custom_pos =>
          /\ hud_edge = "right"
          /\ hud_anchor = IF kbd_dock_open /\ kbd_dock_pos = "top" THEN "bottom" ELSE "top")
    /\ (hud_custom_pos => hud_anchor = "custom")

\* UX-4: The "(Esc)" shortcut hint on Exit Fullscreen is ONLY shown when Escape actually exits
\* fullscreen locally (never misleadingly shown when remote control forwards Escape to the host).
EscHintMatchesLocalExitBehavior ==
    esc_hint_shown <=> ~CurrentControlActive

\* UX-5: Clipboard sync UI and backend gate are STRICTLY limited to the unlocked active remote controller
\* (never permitted for read-only viewers, single-window viewers, preview popups, or locked hosts).
ClipboardStrictlyControllerOnly ==
    /\ (clipboard_dock_open => (CurrentControlActive /\ clipboard_sync_allowed))
    /\ (clipboard_sync_allowed => (host_allow_input /\ ~host_locked /\ ~is_preview_only /\ server_can_control /\ ~is_single_window))

\* UX-6: Whenever PiP is active/starting, a persistent close control is ALWAYS visible,
\* and host lock guarantees PiP is closed.
PipCloseAlwaysReachable ==
    /\ (pip_active => pip_close_btn_visible)
    /\ (host_locked => ~pip_active)

=============================================================================
