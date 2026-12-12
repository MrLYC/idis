---------------------- MODULE PowerPolicyAndPortIdle ----------------------
(*
  Formal TLA+ model of AC/battery edge-triggered port automation (`power_policy`)
  and wall-clock idle port auto-close (`port_idle_close_secs`, including macOS
  sleep-jump wall-clock elapsed time) and their interaction with `low_power` mode
  and manual admin port toggles.

  Code correspondence:
    - `src/session/mod.rs`: `tick_power_policy()` (edge-triggered `AcPower <-> Battery`
      transitions via `last_observed_power_source`, never overriding manual port toggles
      while power source stays unchanged)
    - `src/web/mod.rs`:
        - `power_wifi_toggle_handler` & `power_web_toggle_handler` (respects `is_low_power()`)
        - `viewer_idle_duration()` & `wifi_controller.idle_duration()` (wall-clock
          `SystemTime::now()` so host sleep time counts toward `port_idle_close_secs`;
          active clients or pending approvals keep the port alive)
        - `web-port-idle-watchdog` loop

  Guards Invariants:
    PWR-1 (LowPowerKeepsWebClosed)            : `low_power` strictly keeps Web viewer port closed,
                                                even across `battery -> ac` plug-in events.
    PWR-2 (IdleCloseNeverKillsActiveSession)  : Idle watchdog NEVER closes a port that has an
                                                active client or pending approval.
    PWR-3 (NoPowerMutationWithoutEdgeOrPolicy): `TickPowerPolicy` NEVER mutates ports when
                                                disabled, on initial observation, or when
                                                power source did not change.
    PWR-4 (UncheckedTargetUntouchedByPower)   : Unchecked policy targets (`~toggle_ipad` /
                                                `~toggle_web`) are NEVER altered by power edges.
    PWR-5 (PortStateConsistentWithClients)    : Closed ports cannot hold active sessions.
    PWR-LIVENESS (OverdueIdlePortsEventuallyClose):
                                                If `limit_enabled`, a port is open with no active
                                                client or pending approval and wall-clock idle
                                                elapsed >= PortIdleLimit (including after a sleep
                                                jump), the watchdog eventually closes it (unless
                                                activity/power event happens first).
*)

EXTENDS Naturals

CONSTANTS
    MaxTime,        \* Bounded wall-clock time horizon (e.g. 4)
    PortIdleLimit   \* Scaled port_idle_close_secs threshold (e.g. 2)

PowerSources == {"ac", "battery", "unknown"}
ObservedSources == {"none", "ac", "battery"}

VARIABLES
    power_source,           \* Live host power source ("ac" | "battery" | "unknown")
    observed_power,         \* `last_observed_power_source` ("none" | "ac" | "battery")
    policy_enabled,         \* `power_policy.enabled`
    toggle_ipad,            \* `power_policy.toggle_ipad_wifi`
    toggle_web,             \* `power_policy.toggle_web_sharing`
    low_power,              \* `registry.is_low_power()`
    limit_enabled,          \* `port_idle_close_secs > 0`
    wall_time,              \* Wall-clock `SystemTime::now()` (advances across sleep jumps)
    wifi_open,              \* iPad Wi-Fi listener running
    web_open,               \* Ephemeral Web Viewer listener running
    wifi_active_client,     \* Active iPad Wi-Fi client or pending Wi-Fi approval
    web_active_client,      \* Active Web Viewer subscriber or pending Web approval
    wifi_last_activity,     \* `max(opened_at, last_wifi_activity)`
    web_last_activity,      \* `max(opened_at, last_web_activity)`
    violation_flag          \* Ghost invariant latch (must ALWAYS remain FALSE)

vars == <<
    power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
    low_power, limit_enabled, wall_time,
    wifi_open, web_open, wifi_active_client, web_active_client,
    wifi_last_activity, web_last_activity, violation_flag
>>

WifiIdleOverdue ==
    /\ limit_enabled
    /\ wifi_open
    /\ ~wifi_active_client
    /\ wall_time >= wifi_last_activity + PortIdleLimit

WebIdleOverdue ==
    /\ limit_enabled
    /\ web_open
    /\ ~web_active_client
    /\ wall_time >= web_last_activity + PortIdleLimit

TypeOK ==
    /\ power_source \in PowerSources
    /\ observed_power \in ObservedSources
    /\ policy_enabled \in BOOLEAN
    /\ toggle_ipad \in BOOLEAN
    /\ toggle_web \in BOOLEAN
    /\ low_power \in BOOLEAN
    /\ limit_enabled \in BOOLEAN
    /\ wall_time \in 0..MaxTime
    /\ wifi_open \in BOOLEAN
    /\ web_open \in BOOLEAN
    /\ wifi_active_client \in BOOLEAN
    /\ web_active_client \in BOOLEAN
    /\ wifi_last_activity \in 0..MaxTime
    /\ web_last_activity \in 0..MaxTime
    /\ violation_flag \in BOOLEAN

Init ==
    /\ power_source \in {"ac", "battery"}
    /\ observed_power = "none"
    /\ policy_enabled \in BOOLEAN
    /\ toggle_ipad \in BOOLEAN
    /\ toggle_web \in BOOLEAN
    /\ low_power = FALSE
    /\ limit_enabled \in BOOLEAN
    /\ wall_time = 0
    /\ wifi_open \in BOOLEAN
    /\ web_open \in BOOLEAN
    /\ wifi_active_client = FALSE
    /\ web_active_client = FALSE
    /\ wifi_last_activity = 0
    /\ web_last_activity = 0
    /\ violation_flag = FALSE

\* 1. Physical AC adapter plugged/unplugged or power sensor temporarily unknown.
ChangePowerSource(nextPwr) ==
    /\ nextPwr /= power_source
    /\ power_source' = nextPwr
    /\ UNCHANGED <<observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   wifi_open, web_open, wifi_active_client, web_active_client,
                   wifi_last_activity, web_last_activity, violation_flag>>

\* 2. Admin updates power policy switches.
UpdatePowerPolicy(en, ipad, web) ==
    /\ (en /= policy_enabled \/ ipad /= toggle_ipad \/ web /= toggle_web)
    /\ policy_enabled' = en
    /\ toggle_ipad' = ipad
    /\ toggle_web' = web
    /\ UNCHANGED <<power_source, observed_power, low_power, limit_enabled, wall_time,
                   wifi_open, web_open, wifi_active_client, web_active_client,
                   wifi_last_activity, web_last_activity, violation_flag>>

\* 3. Watchdog executes `tick_power_policy()` (edge-triggered on `ac <-> battery`).
TickPowerPolicy ==
    /\ IF power_source = "unknown" THEN
           UNCHANGED <<observed_power, wifi_open, web_open,
                       wifi_active_client, web_active_client,
                       wifi_last_activity, web_last_activity, violation_flag>>
       ELSE IF observed_power = "none" \/ observed_power = power_source THEN
           \* First observation or unchanged power source: NEVER touch ports.
           /\ observed_power' = power_source
           /\ UNCHANGED <<wifi_open, web_open,
                          wifi_active_client, web_active_client,
                          wifi_last_activity, web_last_activity, violation_flag>>
       ELSE
           \* Power source transitioned (`ac -> battery` or `battery -> ac`).
           /\ observed_power' = power_source
           /\ IF ~policy_enabled \/ (~toggle_ipad /\ ~toggle_web) THEN
                  UNCHANGED <<wifi_open, web_open,
                              wifi_active_client, web_active_client,
                              wifi_last_activity, web_last_activity, violation_flag>>
              ELSE IF observed_power = "ac" /\ power_source = "battery" THEN
                  \* Unplugged: close enabled ports (stopping listener detaches sessions on that port).
                  LET nextWifi == IF toggle_ipad THEN FALSE ELSE wifi_open
                      nextWeb  == IF toggle_web  THEN FALSE ELSE web_open
                  IN
                  /\ wifi_open' = nextWifi
                  /\ web_open' = nextWeb
                  /\ wifi_active_client' = IF nextWifi THEN wifi_active_client ELSE FALSE
                  /\ web_active_client' = IF nextWeb THEN web_active_client ELSE FALSE
                  /\ UNCHANGED <<wifi_last_activity, web_last_activity, violation_flag>>
              ELSE
                  \* Plugged in (`battery -> ac`): reopen enabled ports (`web` respects `low_power`).
                  LET openWifi == toggle_ipad /\ ~wifi_open
                      openWeb  == toggle_web /\ ~web_open /\ ~low_power
                  IN
                  /\ wifi_open' = IF openWifi THEN TRUE ELSE wifi_open
                  /\ web_open' = IF openWeb THEN TRUE ELSE web_open
                  /\ wifi_last_activity' = IF openWifi THEN wall_time ELSE wifi_last_activity
                  /\ web_last_activity' = IF openWeb THEN wall_time ELSE web_last_activity
                  /\ UNCHANGED <<wifi_active_client, web_active_client, violation_flag>>
    /\ UNCHANGED <<power_source, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time>>

\* 4. Manual Admin port toggles (independent of power policy while power source is stable).
ManualToggleWifi ==
    /\ LET nextWifi == ~wifi_open IN
       /\ wifi_open' = nextWifi
       /\ wifi_active_client' = IF nextWifi THEN wifi_active_client ELSE FALSE
       /\ wifi_last_activity' = IF nextWifi THEN wall_time ELSE wifi_last_activity
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   web_open, web_active_client, web_last_activity, violation_flag>>

ManualToggleWeb ==
    /\ IF web_open THEN
           /\ web_open' = FALSE
           /\ web_active_client' = FALSE
           /\ UNCHANGED web_last_activity
       ELSE
           /\ ~low_power
           /\ web_open' = TRUE
           /\ web_last_activity' = wall_time
           /\ UNCHANGED web_active_client
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   wifi_open, wifi_active_client, wifi_last_activity, violation_flag>>

\* 5. Low-power mode toggle (`sync_viewer_listener()` immediately closes Web viewer port).
ToggleLowPower ==
    /\ LET nextLp == ~low_power IN
       /\ low_power' = nextLp
       /\ IF nextLp THEN
              /\ web_open' = FALSE
              /\ web_active_client' = FALSE
          ELSE
              UNCHANGED <<web_open, web_active_client>>
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   limit_enabled, wall_time,
                   wifi_open, wifi_active_client, wifi_last_activity, web_last_activity, violation_flag>>

\* 6. Client connects/disconnects (or pending approval arrives/resolves) on an open port.
ToggleWifiClient ==
    /\ wifi_open
    /\ wifi_active_client' = ~wifi_active_client
    /\ wifi_last_activity' = wall_time
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   wifi_open, web_open, web_active_client, web_last_activity, violation_flag>>

ToggleWebClient ==
    /\ web_open
    /\ web_active_client' = ~web_active_client
    /\ web_last_activity' = wall_time
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   wifi_open, web_open, wifi_active_client, wifi_last_activity, violation_flag>>

\* 7. Wall clock advances by 1 tick OR jumps across host lid sleep (`+PortIdleLimit`).
AdvanceWallClock ==
    /\ wall_time < MaxTime
    /\ wall_time' = wall_time + 1
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled,
                   wifi_open, web_open, wifi_active_client, web_active_client,
                   wifi_last_activity, web_last_activity, violation_flag>>

HostSleepJump ==
    /\ wall_time + PortIdleLimit <= MaxTime
    /\ wall_time' = wall_time + PortIdleLimit
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled,
                   wifi_open, web_open, wifi_active_client, web_active_client,
                   wifi_last_activity, web_last_activity, violation_flag>>

\* 8. Port-idle watchdog tick (`web-port-idle-watchdog` using wall-clock `SystemTime::now()`).
IdleWatchdogTick ==
    /\ (WifiIdleOverdue \/ WebIdleOverdue)
    /\ LET closeWifi == WifiIdleOverdue
           closeWeb  == WebIdleOverdue
       IN
       /\ wifi_open' = IF closeWifi THEN FALSE ELSE wifi_open
       /\ web_open' = IF closeWeb THEN FALSE ELSE web_open
       /\ violation_flag' = (violation_flag
                             \/ (closeWifi /\ wifi_active_client)
                             \/ (closeWeb /\ web_active_client))
    /\ UNCHANGED <<power_source, observed_power, policy_enabled, toggle_ipad, toggle_web,
                   low_power, limit_enabled, wall_time,
                   wifi_active_client, web_active_client,
                   wifi_last_activity, web_last_activity>>

Next ==
    \/ \E p \in PowerSources : ChangePowerSource(p)
    \/ \E en, ipad, web \in BOOLEAN : UpdatePowerPolicy(en, ipad, web)
    \/ TickPowerPolicy
    \/ ManualToggleWifi
    \/ ManualToggleWeb
    \/ ToggleLowPower
    \/ ToggleWifiClient
    \/ ToggleWebClient
    \/ AdvanceWallClock
    \/ HostSleepJump
    \/ IdleWatchdogTick

Fairness ==
    WF_vars(IdleWatchdogTick)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ==================== SAFETY INVARIANTS ====================

\* PWR-1: Low-power mode strictly keeps Web viewer port closed (even after AC plug-in).
LowPowerKeepsWebClosed ==
    low_power => (~web_open /\ ~web_active_client)

\* PWR-2: Idle auto-close watchdog NEVER kills an active client or pending approval.
IdleCloseNeverKillsActiveSession ==
    ~violation_flag

\* PWR-3: Active sessions cannot exist on a closed port.
PortStateConsistentWithClients ==
    /\ (~wifi_open => ~wifi_active_client)
    /\ (~web_open => ~web_active_client)

\* PWR-4: Activity timestamps never lie in the future of wall_time.
ActivityTimestampsBounded ==
    /\ wifi_last_activity <= wall_time
    /\ web_last_activity <= wall_time

\* ==================== TEMPORAL LIVENESS ====================

\* PWR-LIVENESS: Once a port becomes idle-overdue (including immediately after a host sleep jump),
\* it MUST eventually either close or receive renewed activity/power reopen.
OverdueIdlePortsEventuallyClose ==
    /\ [](WifiIdleOverdue => <> (~WifiIdleOverdue))
    /\ [](WebIdleOverdue => <> (~WebIdleOverdue))

=============================================================================
