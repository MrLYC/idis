------------------------ MODULE ConfigAndPresets ------------------------
(*
  Formal TLA+ model of idis unified YAML persistence (`~/.config/idis.yaml`),
  CLI override isolation (`persisted_baseline`), corrupt-YAML read-only protection,
  reversible low-power mode (`LowPowerSnapshot`), named config presets, and
  non-destructive partial `DevicePreferences::merge_from`.

  Code correspondence:
    - `src/user_config.rs` (`UserConfigFile`, `ConfigPreset`, `PollingConfigSection`)
    - `src/session/config_store.rs` (`persist_config_patch`, `apply_user_config`,
      `set_low_power`, `set_max_web_viewers_runtime`, `auto_open_web_viewers_runtime`,
      `save_current_as_preset`, `apply_preset`, `delete_preset`)
    - `src/web/mod.rs` (`sync_viewer_listener`, `prune_and_next_preview_reap`, `viewer_idle_duration`)
    - `src/trust.rs` (`DevicePreferences::merge_from`, `TrustStore::update_device_prefs`)

  Guards Invariants: SEC-2, SEC-4, CFG-1, CFG-2, CFG-3, CFG-4.
*)

EXTENDS Naturals

FpsValues == {15, 30, 60}
MaxWebValues == {0, 1, 4}
PresetSlot == {"none", "30", "60"}
PreviewStates == {"none", "attached", "detached_grace"}

VARIABLES
    disk_corrupt,           \* config_read_only_corrupt
    disk_fps,               \* Value currently persisted on disk
    disk_allow_input,       \* Value currently persisted on disk
    disk_low_power,         \* Value currently persisted on disk
    disk_max_web,           \* Value currently persisted on disk
    baseline_fps,           \* SessionRegistry.persisted_baseline.ipad.fps
    baseline_allow_input,   \* SessionRegistry.persisted_baseline.allow_input
    baseline_low_power,     \* SessionRegistry.persisted_baseline.low_power
    baseline_max_web,       \* SessionRegistry.persisted_baseline.max_web_viewers
    runtime_fps,            \* Live VideoSettings.fps
    runtime_allow_input,    \* Live allow_input
    runtime_low_power,      \* Live low_power
    runtime_max_web,        \* Live max_web_viewers (runtime-only changes preserve disk baseline)
    web_mode_custom,        \* TRUE when web_screen_mode is independent/main (vs default follow_ipad)
    viewer_port_open,       \* Dedicated 0.0.0.0:<random_port> Viewer listener open
    admin_pip_active,       \* Local Admin `/api/admin/screens/ws` PiP stream active (is_admin_pip)
    preview_state,          \* Ephemeral preview popup lifecycle ("none" | "attached" | "detached_grace")
    cli_override_fps,       \* TRUE while CLI `--fps 60` override is active & unedited via UI
    has_lp_snapshot,        \* LowPowerSnapshot.is_some()
    snap_fps,               \* LowPowerSnapshot.fps
    trusted_fps,            \* Set of trusted device fingerprints (must survive all preset/config ops)
    dev_pref_fps,           \* Per-device saved fps ("none" | "60")
    dev_pref_abr,           \* Per-device saved adaptive_quality ("on" | "off")
    custom_preset_fps,      \* Saved custom preset "p1" fps ("none" | "30" | "60")
    active_preset,          \* "none" | "p1" | "eco"
    corrupt_overwritten     \* Sticky violation detector: auto-write hit corrupt disk

vars == <<
    disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
    baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
    runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
    viewer_port_open, admin_pip_active, preview_state,
    cli_override_fps, has_lp_snapshot, snap_fps,
    trusted_fps, dev_pref_fps, dev_pref_abr,
    custom_preset_fps, active_preset, corrupt_overwritten
>>

TypeOK ==
    /\ disk_corrupt \in BOOLEAN
    /\ disk_fps \in FpsValues
    /\ disk_allow_input \in BOOLEAN
    /\ disk_low_power \in BOOLEAN
    /\ disk_max_web \in MaxWebValues
    /\ baseline_fps \in FpsValues
    /\ baseline_allow_input \in BOOLEAN
    /\ baseline_low_power \in BOOLEAN
    /\ baseline_max_web \in MaxWebValues
    /\ runtime_fps \in FpsValues
    /\ runtime_allow_input \in BOOLEAN
    /\ runtime_low_power \in BOOLEAN
    /\ runtime_max_web \in MaxWebValues
    /\ web_mode_custom \in BOOLEAN
    /\ viewer_port_open \in BOOLEAN
    /\ admin_pip_active \in BOOLEAN
    /\ preview_state \in PreviewStates
    /\ cli_override_fps \in BOOLEAN
    /\ has_lp_snapshot \in BOOLEAN
    /\ snap_fps \in FpsValues
    /\ trusted_fps \subseteq {"fp1", "fp2"}
    /\ dev_pref_fps \in {"none", "60"}
    /\ dev_pref_abr \in {"on", "off"}
    /\ custom_preset_fps \in PresetSlot
    /\ active_preset \in {"none", "p1", "eco"}
    /\ corrupt_overwritten \in BOOLEAN

\* Start with a valid disk baseline (fps=30, max_web=4), an optional corrupt-disk scenario,
\* a CLI `--fps 60` override on runtime, and an existing trusted iPad "fp1" with saved fps=60.
Init ==
    /\ disk_corrupt \in BOOLEAN
    /\ disk_fps = 30
    /\ disk_allow_input = FALSE
    /\ disk_low_power = FALSE
    /\ disk_max_web = 4
    /\ baseline_fps = 30
    /\ baseline_allow_input = FALSE
    /\ baseline_low_power = FALSE
    /\ baseline_max_web = 4
    /\ runtime_fps = 60
    /\ runtime_allow_input = FALSE
    /\ runtime_low_power = FALSE
    /\ runtime_max_web = 0
    /\ web_mode_custom = FALSE
    /\ viewer_port_open = FALSE
    /\ admin_pip_active = FALSE
    /\ preview_state = "none"
    /\ cli_override_fps = TRUE
    /\ has_lp_snapshot = FALSE
    /\ snap_fps = 30
    /\ trusted_fps = {"fp1"}
    /\ dev_pref_fps = "60"
    /\ dev_pref_abr = "on"
    /\ custom_preset_fps = "none"
    /\ active_preset = "none"
    /\ corrupt_overwritten = FALSE

SyncViewerListener(next_lp, next_max_web, next_preview) ==
    viewer_port_open' = (~next_lp /\ (next_max_web > 0 \/ next_preview # "none"))

\* 1. Unrelated runtime toggle (`allow_input`): patches ONLY `allow_input` on `persisted_baseline`
\*    (never leaks CLI `runtime_fps = 60` to disk) and skips write if `disk_corrupt` (CFG-1, CFG-2).
ToggleAllowInput ==
    /\ LET next_in == ~runtime_allow_input
           did_write == ~disk_corrupt
       IN
       /\ runtime_allow_input' = next_in
       /\ IF did_write THEN
              /\ baseline_allow_input' = next_in
              /\ disk_allow_input' = next_in
          ELSE
              /\ UNCHANGED <<baseline_allow_input, disk_allow_input>>
       /\ corrupt_overwritten' = (corrupt_overwritten \/ (disk_corrupt /\ did_write))
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_low_power, disk_max_web,
                   baseline_fps, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset>>

\* 2. Reversible low-power toggle (CFG-4): snapshots runtime_fps, drops runtime to 15fps without
\*    clobbering baseline_fps/disk_fps; turning OFF restores exact snapshot!
EnableLowPower ==
    /\ ~runtime_low_power
    /\ LET did_write == ~disk_corrupt IN
       /\ runtime_low_power' = TRUE
       /\ has_lp_snapshot' = TRUE
       /\ snap_fps' = runtime_fps
       /\ runtime_fps' = 15
       /\ runtime_max_web' = 0
       /\ admin_pip_active' = FALSE
       /\ preview_state' = "none"
       /\ SyncViewerListener(TRUE, 0, "none")
       /\ IF did_write THEN
              /\ baseline_low_power' = TRUE
              /\ disk_low_power' = TRUE
          ELSE
              /\ UNCHANGED <<baseline_low_power, disk_low_power>>
       /\ corrupt_overwritten' = (corrupt_overwritten \/ (disk_corrupt /\ did_write))
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_max_web,
                   runtime_allow_input, web_mode_custom, cli_override_fps, trusted_fps, dev_pref_fps, dev_pref_abr,
                   custom_preset_fps, active_preset>>

DisableLowPower ==
    /\ runtime_low_power
    /\ LET did_write == ~disk_corrupt IN
       /\ runtime_low_power' = FALSE
       /\ runtime_fps' = IF has_lp_snapshot THEN snap_fps ELSE baseline_fps
       /\ has_lp_snapshot' = FALSE
       /\ SyncViewerListener(FALSE, runtime_max_web, preview_state)
       /\ IF did_write THEN
              /\ baseline_low_power' = FALSE
              /\ disk_low_power' = FALSE
          ELSE
              /\ UNCHANGED <<baseline_low_power, disk_low_power>>
       /\ corrupt_overwritten' = (corrupt_overwritten \/ (disk_corrupt /\ did_write))
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_max_web,
                   runtime_allow_input, runtime_max_web, web_mode_custom, admin_pip_active, preview_state,
                   cli_override_fps, snap_fps, trusted_fps, dev_pref_fps,
                   dev_pref_abr, custom_preset_fps, active_preset>>

\* 2b. External Viewer port idle auto-close (`set_max_web_viewers_runtime(0)`, SEC-4 + CFG-2):
\*     Fires even while local Admin PiP is active (`admin_pip_active = TRUE`) because Admin PiP
\*     runs on the Admin listener (`/api/admin/screens/ws`), never touching the Viewer port.
\*     Preserves `baseline_max_web` and `disk_max_web` untouched!
IdleCloseViewerPort ==
    /\ runtime_max_web > 0
    /\ preview_state = "none"
    /\ runtime_max_web' = 0
    /\ SyncViewerListener(runtime_low_power, 0, "none")
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, web_mode_custom,
                   admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 2c. Quick-open Web viewers (`auto_open_web_viewers_runtime()`, CFG-2):
\*     Restores `baseline_max_web` (clamped >= 1) in runtime WITHOUT overwriting disk `idis.yaml`!
QuickAutoOpenWebViewers ==
    /\ ~runtime_low_power
    /\ runtime_max_web = 0
    /\ LET next_max == IF baseline_max_web > 0 THEN baseline_max_web ELSE 1 IN
       /\ runtime_max_web' = next_max
       /\ SyncViewerListener(FALSE, next_max, preview_state)
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, web_mode_custom,
                   admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 2c-2. Unified UI toggle PAUSE (`pause_web_viewers: true`, CFG-3 + SEC-4):
\*       Pauses external Web viewing at runtime (`runtime_max_web' = 0`) and closes external
\*       Viewer listener when no preview popup is active, WITHOUT clobbering `disk_max_web`
\*       or `baseline_max_web`.
PauseWebSharingRuntime ==
    /\ ~runtime_low_power
    /\ runtime_max_web > 0
    /\ runtime_max_web' = 0
    /\ SyncViewerListener(FALSE, 0, preview_state)
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, web_mode_custom,
                   admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 2c-3. Switch web screen mode or reset web video (`reset_web_video: true`):
\*       Resetting web video quality/mode returns `web_mode_custom` to FALSE (`follow_ipad`)
\*       WITHOUT closing the external Viewer port, clobbering `max_web_viewers`, or dropping `trusted_fps`.
SwitchWebScreenModeCustom ==
    /\ ~web_mode_custom
    /\ web_mode_custom' = TRUE
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

ResetWebVideoOnly ==
    /\ web_mode_custom
    /\ web_mode_custom' = FALSE
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 2d. Local Admin Video PiP (`/api/admin/screens/ws`, SEC-2 + SEC-4):
\*     Never opens the external `0.0.0.0` Viewer listener and never blocks idle close.
ToggleAdminPip ==
    /\ ~runtime_low_power
    /\ admin_pip_active' = ~admin_pip_active
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 2e. Ephemeral Preview Popup lifecycle (`PreviewSession` attach -> detach -> 30s grace reap / Admin logout).
PreviewPopupOpen ==
    /\ ~runtime_low_power
    /\ preview_state = "none"
    /\ preview_state' = "attached"
    /\ SyncViewerListener(FALSE, runtime_max_web, "attached")
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   admin_pip_active, cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

PreviewPopupDetach ==
    /\ preview_state = "attached"
    /\ preview_state' = "detached_grace"
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, admin_pip_active,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

PreviewReapOrAdminLogout ==
    /\ preview_state # "none"
    /\ preview_state' = "none"
    /\ SyncViewerListener(runtime_low_power, runtime_max_web, "none")
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   admin_pip_active, cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 3. Save current runtime as custom preset "p1" (blocked if disk_corrupt; never drops trusted_fps).
SavePresetP1 ==
    /\ ~disk_corrupt
    /\ custom_preset_fps' = IF runtime_fps = 60 THEN "60" ELSE "30"
    /\ active_preset' = "p1"
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, corrupt_overwritten>>

\* 4. Apply built-in "eco" or custom "p1" preset (SEC-4: preserves trusted_fps; clears stale per-device
\*    prefs and CLI overrides because user explicitly applied a full config preset).
ApplyBuiltInEcoPreset ==
    /\ ~disk_corrupt
    /\ runtime_low_power' = TRUE
    /\ runtime_fps' = 15
    /\ runtime_max_web' = 0
    /\ admin_pip_active' = FALSE
    /\ preview_state' = "none"
    /\ SyncViewerListener(TRUE, 0, "none")
    /\ baseline_low_power' = TRUE
    /\ baseline_fps' = 15
    /\ disk_low_power' = TRUE
    /\ disk_fps' = 15
    /\ cli_override_fps' = FALSE
    /\ has_lp_snapshot' = FALSE
    /\ dev_pref_fps' = "none"
    /\ active_preset' = "eco"
    /\ UNCHANGED <<disk_corrupt, disk_allow_input, disk_max_web,
                   baseline_allow_input, baseline_max_web, runtime_allow_input, web_mode_custom,
                   snap_fps, trusted_fps, dev_pref_abr, custom_preset_fps,
                   corrupt_overwritten>>

ApplyCustomPresetP1 ==
    /\ ~disk_corrupt
    /\ custom_preset_fps # "none"
    /\ LET f == IF custom_preset_fps = "60" THEN 60 ELSE 30 IN
       /\ runtime_low_power' = FALSE
       /\ runtime_fps' = f
       /\ SyncViewerListener(FALSE, runtime_max_web, preview_state)
       /\ baseline_low_power' = FALSE
       /\ baseline_fps' = f
       /\ disk_low_power' = FALSE
       /\ disk_fps' = f
       /\ cli_override_fps' = FALSE
       /\ has_lp_snapshot' = FALSE
       /\ dev_pref_fps' = "none"
       /\ active_preset' = "p1"
    /\ UNCHANGED <<disk_corrupt, disk_allow_input, disk_max_web,
                   baseline_allow_input, baseline_max_web, runtime_allow_input,
                   runtime_max_web, web_mode_custom, admin_pip_active, preview_state,
                   snap_fps, trusted_fps, dev_pref_abr, custom_preset_fps,
                   corrupt_overwritten>>

DeletePresetP1 ==
    /\ ~disk_corrupt
    /\ custom_preset_fps # "none"
    /\ custom_preset_fps' = "none"
    /\ active_preset' = IF active_preset = "p1" THEN "none" ELSE active_preset
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, dev_pref_abr, corrupt_overwritten>>

\* 5. Partial per-device preference update (`DevicePreferences::merge_from`, SEC-4):
\*    Toggling `adaptive_quality` merges ONLY `dev_pref_abr`, preserving `dev_pref_fps`!
PartialDevicePrefToggleAbr ==
    /\ dev_pref_abr' = IF dev_pref_abr = "on" THEN "off" ELSE "on"
    /\ UNCHANGED <<disk_corrupt, disk_fps, disk_allow_input, disk_low_power, disk_max_web,
                   baseline_fps, baseline_allow_input, baseline_low_power, baseline_max_web,
                   runtime_fps, runtime_allow_input, runtime_low_power, runtime_max_web, web_mode_custom,
                   viewer_port_open, admin_pip_active, preview_state,
                   cli_override_fps, has_lp_snapshot, snap_fps,
                   trusted_fps, dev_pref_fps, custom_preset_fps, active_preset,
                   corrupt_overwritten>>

\* 6. Admin explicit repair of corrupt YAML (CFG-2, CFG-3).
RepairCorruptYaml ==
    /\ disk_corrupt
    /\ disk_corrupt' = FALSE
    /\ disk_fps' = 30
    /\ baseline_fps' = 30
    /\ runtime_fps' = 30
    /\ disk_allow_input' = FALSE
    /\ baseline_allow_input' = FALSE
    /\ runtime_allow_input' = FALSE
    /\ disk_low_power' = FALSE
    /\ baseline_low_power' = FALSE
    /\ runtime_low_power' = FALSE
    /\ disk_max_web' = 4
    /\ baseline_max_web' = 4
    /\ runtime_max_web' = 4
    /\ SyncViewerListener(FALSE, 4, preview_state)
    /\ cli_override_fps' = FALSE
    /\ has_lp_snapshot' = FALSE
    /\ UNCHANGED <<web_mode_custom, admin_pip_active, preview_state, snap_fps, trusted_fps, dev_pref_fps, dev_pref_abr,
                   custom_preset_fps, active_preset, corrupt_overwritten>>

Next ==
    \/ ToggleAllowInput
    \/ EnableLowPower
    \/ DisableLowPower
    \/ IdleCloseViewerPort
    \/ QuickAutoOpenWebViewers
    \/ PauseWebSharingRuntime
    \/ SwitchWebScreenModeCustom
    \/ ResetWebVideoOnly
    \/ ToggleAdminPip
    \/ PreviewPopupOpen
    \/ PreviewPopupDetach
    \/ PreviewReapOrAdminLogout
    \/ SavePresetP1
    \/ ApplyBuiltInEcoPreset
    \/ ApplyCustomPresetP1
    \/ DeletePresetP1
    \/ PartialDevicePrefToggleAbr
    \/ RepairCorruptYaml

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* CFG-1: Temporary CLI `--fps 60` override NEVER leaks to disk during unrelated edits or low-power toggles.
CliOverrideNeverLeaksToDisk ==
    cli_override_fps => (disk_fps = 30 /\ baseline_fps = 30)

\* CFG-2: Automatic background saves NEVER overwrite a corrupt YAML file on disk.
CorruptDiskNeverAutoOverwritten ==
    /\ ~corrupt_overwritten
    /\ disk_corrupt => (disk_fps = 30 /\ ~disk_allow_input /\ ~disk_low_power /\ disk_max_web = 4)

\* CFG-3: When disk is clean, `disk` and `persisted_baseline` are strictly synchronized
\* (runtime-only idle-close / quick-open never clobber persisted `max_web_viewers`).
DiskAndBaselineConsistentWhenClean ==
    (~disk_corrupt) =>
        (disk_fps = baseline_fps /\ disk_allow_input = baseline_allow_input
         /\ disk_low_power = baseline_low_power /\ disk_max_web = baseline_max_web)

\* SEC-2 / SEC-4: Local Admin PiP NEVER opens the external Viewer listener; when both public
\* viewing (`runtime_max_web = 0`) and ephemeral preview popups (`preview_state = "none"`) are
\* closed (or low_power is active), the external 0.0.0.0 Viewer port MUST be closed.
AdminPipNeverOpensExternalPort ==
    (runtime_low_power \/ (runtime_max_web = 0 /\ preview_state = "none")) => ~viewer_port_open

\* SEC-4: Config/preset operations NEVER drop existing trusted device fingerprints.
PresetOpsNeverLoseTrustedDevices ==
    "fp1" \in trusted_fps

\* SEC-4: Partial `DevicePreferences::merge_from` NEVER clobbers unrelated saved per-device fields
\* (per-device fps is only cleared when user explicitly applies a full preset).
PartialPrefMergeNeverClobbersFps ==
    (cli_override_fps) => (dev_pref_fps = "60")

\* CFG-4: Low-power snapshot lifecycle is clean (no dangling snapshot once exited).
LowPowerSnapshotConsistent ==
    (~runtime_low_power) => (~has_lp_snapshot)

=============================================================================
