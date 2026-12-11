------------------------ MODULE SidecarTouchCursor ------------------------
(*
  Formal TLA+ model of macOS Sidecar-style iPad touch cursor hiding and
  physical-mouse restoration (`macos/bridge.m`: `id_macos_set_sidecar_touch_enabled`,
  `id_macos_restore_sidecar_cursor`, `id_sidecar_event_tap_cb`, `id_sidecar_begin_touch_if_needed`).

  Guarantees:
    - Zero stuck-invisible cursor: `cursor_hidden` is ONLY possible while BOTH
      the background `CGEventTap` thread AND `SetsCursorInBackground` are active.
    - Non-Sidecar input (Web remote control), disabling the feature, CGEventTap timeout,
      iPad disconnect, or host lock ALWAYS restore cursor visibility immediately.
    - When `CGEventTap` is unavailable (fallback mode), touch never hides the cursor
      and warps back immediately on touch end.
*)

EXTENDS Naturals

VARIABLES
    enabled,            \* gSidecarEnabled
    tap_ready,          \* gSidecarTapReady (dedicated CGEventTap thread active)
    bg_cursor_allowed,  \* CGSSetConnectionProperty("SetsCursorInBackground") succeeded
    active,             \* gSidecarActive (origin saved, awaiting physical mouse restore)
    cursor_hidden,      \* gSidecarCursorHidden (CGDisplayHideCursor active)
    saved_origin_valid, \* gSidecarSavedOrigin holds pre-touch physical mouse location
    cursor_loc          \* "mac" | "ipad"

vars == <<
    enabled, tap_ready, bg_cursor_allowed,
    active, cursor_hidden, saved_origin_valid, cursor_loc
>>

TypeOK ==
    /\ enabled \in BOOLEAN
    /\ tap_ready \in BOOLEAN
    /\ bg_cursor_allowed \in BOOLEAN
    /\ active \in BOOLEAN
    /\ cursor_hidden \in BOOLEAN
    /\ saved_origin_valid \in BOOLEAN
    /\ cursor_loc \in {"mac", "ipad"}

Init ==
    /\ enabled = TRUE
    /\ tap_ready \in BOOLEAN
    /\ bg_cursor_allowed \in BOOLEAN
    /\ active = FALSE
    /\ cursor_hidden = FALSE
    /\ saved_origin_valid = FALSE
    /\ cursor_loc = "mac"

\* Toggle feature ON (lazily starts CGEventTap if Accessibility + GUI session available).
EnableSidecar ==
    /\ ~enabled
    /\ enabled' = TRUE
    /\ tap_ready' \in BOOLEAN
    /\ bg_cursor_allowed' \in BOOLEAN
    /\ UNCHANGED <<active, cursor_hidden, saved_origin_valid, cursor_loc>>

\* Toggle feature OFF -> restore cursor to saved origin if active, show cursor, stop tap.
DisableSidecar ==
    /\ enabled
    /\ enabled' = FALSE
    /\ tap_ready' = FALSE
    /\ cursor_loc' = IF active THEN "mac" ELSE cursor_loc
    /\ active' = FALSE
    /\ cursor_hidden' = FALSE
    /\ saved_origin_valid' = FALSE
    /\ UNCHANGED bg_cursor_allowed

\* iPad touch or edge-gesture hotkey with sidecar_touch = TRUE.
IpadSidecarTouch ==
    /\ enabled
    /\ IF tap_ready THEN
           /\ active' = TRUE
           /\ saved_origin_valid' = TRUE
           /\ cursor_hidden' = bg_cursor_allowed
           /\ cursor_loc' = "ipad"
       ELSE
           \* Fallback mode: never hide cursor; warp to iPad then restore on touch end.
           /\ active' = FALSE
           /\ saved_origin_valid' = FALSE
           /\ cursor_hidden' = FALSE
           /\ cursor_loc' = "mac"
    /\ UNCHANGED <<enabled, tap_ready, bg_cursor_allowed>>

\* Physical Mac mouse/trackpad movement intercepted by dedicated CGEventTap thread.
PhysicalMouseMove ==
    /\ tap_ready
    /\ active
    /\ active' = FALSE
    /\ cursor_hidden' = FALSE
    /\ saved_origin_valid' = FALSE
    /\ cursor_loc' = "mac"
    /\ UNCHANGED <<enabled, tap_ready, bg_cursor_allowed>>

\* WindowServer fires kCGEventTapDisabledByTimeout / UserInput -> show cursor & re-enable tap.
TapDisabledByTimeout ==
    /\ tap_ready
    /\ active
    /\ active' = FALSE
    /\ cursor_hidden' = FALSE
    /\ saved_origin_valid' = FALSE
    /\ UNCHANGED <<enabled, tap_ready, bg_cursor_allowed, cursor_loc>>

\* Web remote control input (`sidecar_touch = 0`): clear sidecar state & show cursor on target.
WebRemoteInput ==
    /\ active' = FALSE
    /\ cursor_hidden' = FALSE
    /\ saved_origin_valid' = FALSE
    /\ cursor_loc' = "ipad"
    /\ UNCHANGED <<enabled, tap_ready, bg_cursor_allowed>>

\* iPad session disconnect, host lock, view-only toggle, or shutdown (`id_macos_restore_sidecar_cursor`).
RestoreSidecarCursor ==
    /\ active
    /\ active' = FALSE
    /\ cursor_hidden' = FALSE
    /\ saved_origin_valid' = FALSE
    /\ cursor_loc' = "mac"
    /\ UNCHANGED <<enabled, tap_ready, bg_cursor_allowed>>

Next ==
    \/ EnableSidecar
    \/ DisableSidecar
    \/ IpadSidecarTouch
    \/ PhysicalMouseMove
    \/ TapDisabledByTimeout
    \/ WebRemoteInput
    \/ RestoreSidecarCursor

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(PhysicalMouseMove \/ RestoreSidecarCursor \/ TapDisabledByTimeout)

\* ==================== SAFETY INVARIANTS ====================

\* Never hide the global cursor unless BOTH CGEventTap AND SetsCursorInBackground are active.
HiddenImpliesTapAndBgReady ==
    cursor_hidden => (tap_ready /\ bg_cursor_allowed)

\* Cursor is only hidden while an active Sidecar touch session holds a saved origin.
HiddenImpliesActive ==
    cursor_hidden => active

\* Disabling Sidecar touch always leaves cursor visible and Sidecar inactive.
DisabledImpliesVisibleAndInactive ==
    (~enabled) => (~cursor_hidden /\ ~active)

\* Whenever Sidecar touch is active, a valid restore origin has been captured.
ActiveImpliesSavedOrigin ==
    active => saved_origin_valid

\* ==================== LIVENESS PROPERTIES ====================

\* A hidden cursor is guaranteed to eventually become visible again (never permanently stuck invisible).
HiddenCursorEventuallyRestores ==
    [](cursor_hidden => <>(~cursor_hidden))

=============================================================================
