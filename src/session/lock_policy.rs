use super::flow_control::{sync_capture_pause_states_inner, SharedCaptureHandle};
use super::SessionRegistry;
use crate::config::LockAction;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info};

impl SessionRegistry {
    pub fn notify_lifecycle_wakeup(&self) {
        let (lock, cvar) = &*self.activity_signal;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
        }
        cvar.notify_all();
    }

    pub fn record_external_activity(&self) {
        if let Ok(mut ts) = self.last_global_activity.lock() {
            *ts = Instant::now();
        }
        self.notify_lifecycle_wakeup();
    }

    pub fn inc_external_active_session(&self) {
        self.external_active_sessions.fetch_add(1, Ordering::AcqRel);
        self.record_external_activity();
    }

    pub fn dec_external_active_session(&self) {
        let mut cur = self.external_active_sessions.load(Ordering::Acquire);
        while cur > 0 {
            match self.external_active_sessions.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        self.record_external_activity();
    }

    /// True if any iPad session (including pre-auth/handshaking), Web viewer, standalone virtual
    /// display, external protocol session (e.g. OpenDisplay), or continuous screenshot worker is currently active.
    pub fn has_any_sessions_or_viewers(&self) -> bool {
        !self.sessions.lock().unwrap().is_empty()
            || !self.web_subscribers.lock().unwrap().is_empty()
            || self.has_standalone_virtual_displays()
            || self.is_auto_screenshot_running()
            || self.external_active_sessions.load(Ordering::Acquire) > 0
    }

    /// Block with zero periodic CPU wakeups while idle until either:
    /// - `stop` becomes `true`,
    /// - a session or Web viewer connects (or `notify_lifecycle_wakeup()` fires), or
    /// - `max_wait` elapses (when `--idle-exit-secs > 0`).
    ///
    /// Uses a generation-snapshot check so `activity_signal` remains a strict leaf lock (never
    /// nested with `sessions`/`web_subscribers`) while guaranteeing zero lost wakeups.
    pub fn wait_idle(&self, stop: &AtomicBool, max_wait: Option<Duration>) {
        let (lock, cvar) = &*self.activity_signal;
        let observed_seq = *lock.lock().unwrap();
        if stop.load(Ordering::SeqCst) || self.has_any_sessions_or_viewers() {
            return;
        }
        let guard = lock.lock().unwrap();
        if *guard != observed_seq || stop.load(Ordering::SeqCst) {
            return;
        }
        let _guard = match max_wait {
            Some(dur) if dur.is_zero() => guard,
            Some(dur) => {
                cvar.wait_timeout_while(guard, dur, |seq| {
                    *seq == observed_seq && !stop.load(Ordering::SeqCst)
                })
                .unwrap()
                .0
            }
            None => cvar
                .wait_while(guard, |seq| {
                    *seq == observed_seq && !stop.load(Ordering::SeqCst)
                })
                .unwrap(),
        };
    }

    pub fn lifecycle_seq(&self) -> u64 {
        *self.activity_signal.0.lock().unwrap()
    }

    /// Zero-polling condvar wait keyed to a previously observed `lifecycle_seq()` so callers can
    /// inspect state, compute an exact deadline, and sleep with zero lost-wakeup races.
    pub fn wait_lifecycle_since(
        &self,
        observed_seq: u64,
        stop_a: &AtomicBool,
        stop_g: &AtomicBool,
        max_wait: Option<Duration>,
    ) {
        let (lock, cvar) = &*self.activity_signal;
        let guard = lock.lock().unwrap();
        if *guard != observed_seq || stop_a.load(Ordering::SeqCst) || stop_g.load(Ordering::SeqCst) {
            return;
        }
        let _guard = match max_wait {
            Some(dur) if dur.is_zero() => guard,
            Some(dur) => {
                cvar.wait_timeout_while(guard, dur, |seq| {
                    *seq == observed_seq
                        && !stop_a.load(Ordering::SeqCst)
                        && !stop_g.load(Ordering::SeqCst)
                })
                .unwrap()
                .0
            }
            None => cvar
                .wait_while(guard, |seq| {
                    *seq == observed_seq
                        && !stop_a.load(Ordering::SeqCst)
                        && !stop_g.load(Ordering::SeqCst)
                })
                .unwrap(),
        };
    }

    /// Sleep up to `max_wait` during active sessions, waking immediately if `stop` is set or
    /// `notify_lifecycle_wakeup()` fires (e.g. display creation/reconfigure so macOS drains its
    /// main `CFRunLoop` promptly even when `main_loop_ms` is configured high).
    pub fn wait_active_tick(&self, stop: &AtomicBool, max_wait: Duration) {
        if stop.load(Ordering::SeqCst) || max_wait.is_zero() {
            return;
        }
        let (lock, cvar) = &*self.activity_signal;
        let guard = lock.lock().unwrap();
        let observed_seq = *guard;
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let _ = cvar.wait_timeout_while(guard, max_wait, |seq| {
            *seq == observed_seq && !stop.load(Ordering::SeqCst)
        });
    }

    /// Called when the host detects a sleep/wake clock jump so active sessions and `--idle-exit-secs`
    /// receive a clean post-wake grace window instead of being instantaneously reaped on wake.
    ///
    /// Idle external listening ports (`port_idle_close_secs`) are ONLY refreshed if active clients
    /// were connected on that port — waking from overnight sleep with 0 connected clients must NOT
    /// reset port idle timers, and instead immediately wakes the watchdog to close overdue ports.
    pub fn on_system_wake(&self) {
        let now = Instant::now();
        self.record_external_activity();
        if self.has_active_wifi_sessions() {
            self.record_wifi_activity();
        }
        if self.active_viewer_port_subscribers() > 0 {
            self.record_web_activity();
        }
        self.cancel_auto_lock_on_disconnect("system_wake");
        if let Ok(mut g) = self.wake_grace_until.lock() {
            *g = Some(now + Duration::from_secs(15));
        }
        if let Ok(mut map) = self.sessions.lock() {
            for sess in map.values_mut() {
                if sess.authorized {
                    sess.last_activity = now;
                    if sess.data_detached_at.is_some() {
                        sess.data_detached_at = Some(now);
                    }
                    if sess.capture.is_none() && sess.authorized_at.is_some() {
                        sess.authorized_at = Some(now);
                    }
                }
            }
        }
        // Wake `web-port-idle-watchdog` immediately so ports whose wall-clock idle limit elapsed
        // while the host was asleep are closed promptly upon wake instead of waiting on a stale sleep.
        self.notify_lifecycle_wakeup();
    }

    pub fn lock_action_ipad(&self) -> LockAction {
        *self.lock_action_ipad.lock().unwrap()
    }

    pub fn lock_action_web(&self) -> LockAction {
        *self.lock_action_web.lock().unwrap()
    }

    /// Backwards-compatible shorthand returning the iPad lock policy.
    pub fn lock_action(&self) -> LockAction {
        self.lock_action_ipad()
    }

    pub fn lock_delay_secs(&self) -> u64 {
        self.lock_delay_secs.load(Ordering::Acquire)
    }

    pub fn set_lock_delay_secs(&self, secs: u64) {
        let clamped = secs.min(3600);
        let prev = self.lock_delay_secs.swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Host screen-lock grace delay updated: {prev}s -> {clamped}s");
            self.persist_config_patch(|c| c.lock_delay_secs = clamped);
        }
        self.tick_host_lock_policy();
    }

    pub fn auto_lock_on_disconnect_secs(&self) -> u64 {
        self.auto_lock_on_disconnect_secs.load(Ordering::Acquire)
    }

    pub fn set_auto_lock_on_disconnect_secs(&self, secs: u64) {
        let clamped = secs.min(3600);
        let prev = self
            .auto_lock_on_disconnect_secs
            .swap(clamped, Ordering::AcqRel);
        if prev != clamped {
            info!("Disconnect auto-lock delay updated: {prev}s -> {clamped}s");
            self.persist_config_patch(|c| c.auto_lock_on_disconnect_secs = clamped);
        }
        if clamped == 0 {
            self.cancel_auto_lock_on_disconnect("disabled");
        }
        self.notify_lifecycle_wakeup();
    }

    /// Arm the disconnect auto-lock countdown when `auto_lock_on_disconnect_secs > 0` and
    /// neither an authorized iPad session nor an active Web remote controller remains connected.
    pub fn arm_auto_lock_on_disconnect_if_idle(&self, trigger_source: &str) {
        let secs = self.auto_lock_on_disconnect_secs();
        if secs == 0 || self.is_host_screen_locked() {
            return;
        }
        let has_auth_ipad = self
            .sessions
            .lock()
            .map(|m| m.values().any(|s| s.authorized))
            .unwrap_or(false);
        let has_web_ctrl = self.web_controller_id.load(Ordering::Acquire) != 0;
        if has_auth_ipad || has_web_ctrl {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(secs);
        if let Ok(mut g) = self.auto_lock_deadline.lock() {
            *g = Some(deadline);
        }
        info!("Disconnect auto-lock armed ({secs}s after {trigger_source} disconnected)");
        self.notify_lifecycle_wakeup();
    }

    /// Cancel any armed disconnect auto-lock countdown (e.g., iPad/controller reconnected, host
    /// already locked, or user disabled the feature).
    pub fn cancel_auto_lock_on_disconnect(&self, reason: &str) {
        let had = self
            .auto_lock_deadline
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .is_some();
        if had {
            info!("Cancelled pending disconnect auto-lock ({reason})");
        }
    }

    /// Remaining duration before an armed disconnect auto-lock triggers (`None` if not armed).
    pub fn pending_auto_lock_remaining(&self) -> Option<Duration> {
        let deadline = self.auto_lock_deadline.lock().ok().and_then(|g| *g)?;
        Some(deadline.saturating_duration_since(Instant::now()))
    }

    /// Execute the pending disconnect auto-lock if its deadline has elapsed and no iPad / Web
    /// controller has reconnected in the meantime. Returns `true` if `lock_host_screen()` ran.
    pub fn tick_auto_lock_on_disconnect(&self) -> bool {
        let secs = self.auto_lock_on_disconnect_secs();
        if secs == 0 {
            self.cancel_auto_lock_on_disconnect("disabled");
            return false;
        }
        let due = {
            let mut g = self.auto_lock_deadline.lock().unwrap();
            match *g {
                Some(dl) if Instant::now() >= dl => {
                    *g = None;
                    true
                }
                _ => false,
            }
        };
        if !due {
            return false;
        }
        let has_auth_ipad = self
            .sessions
            .lock()
            .map(|m| m.values().any(|s| s.authorized))
            .unwrap_or(false);
        let has_web_ctrl = self.web_controller_id.load(Ordering::Acquire) != 0;
        if has_auth_ipad || has_web_ctrl || self.backend.is_host_screen_locked() {
            return false;
        }
        info!("Disconnect auto-lock delay ({secs}s) elapsed — locking host screen");
        if let Err(e) = self.backend.lock_host_screen() {
            tracing::warn!("Disconnect auto-lock failed: {e:#}");
            return false;
        }
        self.stop_auto_screenshot_if_stop_on_lock();
        true
    }

    pub fn set_lock_action_ipad(&self, action: LockAction) {
        let prev = {
            let mut g = self.lock_action_ipad.lock().unwrap();
            let p = *g;
            *g = action;
            p
        };
        if prev != action {
            info!("Host screen-lock policy (iPad) updated: {prev:?} -> {action:?}");
            crate::debug_trace::record(
                "lifecycle",
                "lock_action_changed",
                serde_json::json!({ "target": "ipad", "from": prev, "to": action }),
            );
            self.persist_config_patch(|c| c.lock_action_ipad = action);
        }
        self.refresh_lock_policy_if_locked();
    }

    pub fn set_lock_action_web(&self, action: LockAction) {
        let prev = {
            let mut g = self.lock_action_web.lock().unwrap();
            let p = *g;
            *g = action;
            p
        };
        if prev != action {
            info!("Host screen-lock policy (Web) updated: {prev:?} -> {action:?}");
            crate::debug_trace::record(
                "lifecycle",
                "lock_action_changed",
                serde_json::json!({ "target": "web", "from": prev, "to": action }),
            );
            self.persist_config_patch(|c| c.lock_action_web = action);
        }
        self.refresh_lock_policy_if_locked();
    }

    /// Legacy unified setter: updates both iPad and Web lock-screen policies.
    pub fn set_lock_action(&self, action: LockAction) {
        self.set_lock_action_ipad(action);
        self.set_lock_action_web(action);
    }

    pub(super) fn refresh_lock_policy_if_locked(&self) {
        let transition = {
            let _lg = self.host_lock_mutex.lock().unwrap();
            if !self.is_host_screen_locked() {
                None
            } else if self.lock_action_ipad() == LockAction::Keep
                && self.lock_action_web() == LockAction::Keep
            {
                self.host_lock_enforced.store(false, Ordering::SeqCst);
                let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                Some((false, ep))
            } else if self.host_lock_enforced.load(Ordering::Acquire) {
                let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                Some((true, ep))
            } else {
                let delay = Duration::from_secs(self.lock_delay_secs());
                let elapsed_ok = self
                    .host_locked_since
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|since| since.elapsed() >= delay);
                if elapsed_ok {
                    self.host_lock_enforced.store(true, Ordering::SeqCst);
                    let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    Some((true, ep))
                } else {
                    None
                }
            }
        };
        if let Some((enforced, ep)) = transition {
            self.apply_host_lock_state(enforced, ep);
        }
    }

    pub fn is_host_screen_locked(&self) -> bool {
        self.host_screen_locked.load(Ordering::Acquire)
    }

    pub fn is_host_lock_enforced(&self) -> bool {
        self.host_lock_enforced.load(Ordering::Acquire)
    }

    pub fn is_host_lock_paused_ipad(&self) -> bool {
        self.host_lock_paused_ipad.load(Ordering::Acquire)
    }

    pub fn is_host_lock_paused_web(&self) -> bool {
        self.host_lock_paused_web.load(Ordering::Acquire)
    }

    pub fn lock_state_epoch(&self) -> u64 {
        self.lock_state_epoch.load(Ordering::Acquire)
    }

    /// True while the host screen is locked, grace delay has elapsed, and iPad lock policy is `disconnect`.
    pub fn is_ipad_lock_disconnect_blocking(&self) -> bool {
        self.is_host_screen_locked()
            && self.host_lock_enforced.load(Ordering::Acquire)
            && self.lock_action_ipad() == LockAction::Disconnect
    }

    /// True while the host screen is locked, grace delay has elapsed, and Web lock policy is `disconnect`.
    pub fn is_web_lock_disconnect_blocking(&self) -> bool {
        self.is_host_screen_locked()
            && self.host_lock_enforced.load(Ordering::Acquire)
            && self.lock_action_web() == LockAction::Disconnect
    }

    /// True while the host screen is locked (including during grace delay for existing sessions)
    /// and Web lock policy is `disconnect`, so NEW incoming Web viewers are rejected immediately.
    pub fn is_web_lock_disconnect_admit_blocked(&self) -> bool {
        self.is_host_screen_locked() && self.lock_action_web() == LockAction::Disconnect
    }

    /// Fast non-blocking check indicating whether the live OS lock state differs from cached state
    /// or a pending lock grace countdown needs evaluation (used by HTTP handlers to defer heavy
    /// FFmpeg/capture transitions off the request thread).
    pub fn has_pending_lock_transition(&self) -> bool {
        if !self.backend.capabilities().screen_lock_detection {
            return false;
        }
        let cur_locked = self.backend.is_host_screen_locked();
        if cur_locked != self.is_host_screen_locked() {
            return true;
        }
        if cur_locked && !self.is_host_lock_enforced() {
            let delay = Duration::from_secs(self.lock_delay_secs());
            return self
                .host_locked_since
                .lock()
                .ok()
                .and_then(|g| *g)
                .is_some_and(|since| since.elapsed() >= delay);
        }
        false
    }

    /// Lazily synchronize cached host screen-lock state with the live OS lock status.
    ///
    /// Because the main loop skips periodic `is_host_screen_locked()` WindowServer IPC while idle,
    /// admission paths (iPad handshake, Web `/ws/stream`, `subscribe_web_stream`, `/api/admin/state`)
    /// call this on demand so:
    /// 1. Unlocking the host while idle immediately clears a prior `on-lock=disconnect` lockout.
    /// 2. Locking the host while idle is enforced immediately on incoming connections without
    ///    granting a fresh `lock_delay_secs` window of live streaming on an already-locked screen.
    pub fn refresh_host_lock_state_now(&self, enforce_immediately_if_locked: bool) {
        if !self.backend.capabilities().screen_lock_detection {
            return;
        }
        let cur_locked = self.backend.is_host_screen_locked();
        let prev_locked = self.is_host_screen_locked();
        let has_active_auth = if cur_locked && enforce_immediately_if_locked {
            let map = self.sessions.lock().unwrap();
            let subs = self.web_subscribers.lock().unwrap();
            map.values().any(|s| s.authorized) || !subs.is_empty()
        } else {
            false
        };
        if cur_locked != prev_locked {
            if cur_locked && enforce_immediately_if_locked {
                // If an authorized iPad/Web session is already active when an incoming probe
                // observes the OS lock transition before the 1s main-loop poll, preserve the
                // configured grace delay for existing active sessions (P1-A1).
                self.on_host_screen_lock_changed_with_grace(true, has_active_auth);
            } else {
                self.on_host_screen_lock_changed(cur_locked);
            }
        } else if cur_locked {
            if enforce_immediately_if_locked && !self.is_host_lock_enforced() {
                // Only escalate an active grace countdown into global enforcement when NO authorized
                // session or viewer is currently protected by the grace period (e.g. waking from idle).
                // Incoming unauthenticated probes during an active session's grace delay must NOT
                // prematurely kill already-streaming authorized devices (Bug A4).
                if has_active_auth {
                    self.tick_host_lock_policy();
                    return;
                }
                let ep_opt = {
                    let _lg = self.host_lock_mutex.lock().unwrap();
                    if !self.is_host_screen_locked() || self.is_host_lock_enforced() {
                        return;
                    }
                    let act_ipad = self.lock_action_ipad();
                    let act_web = self.lock_action_web();
                    if act_ipad == LockAction::Keep && act_web == LockAction::Keep {
                        None
                    } else {
                        self.host_lock_enforced.store(true, Ordering::SeqCst);
                        Some(self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1)
                    }
                };
                if let Some(ep) = ep_opt {
                    self.apply_host_lock_state(true, ep);
                }
            } else {
                self.tick_host_lock_policy();
            }
        }
    }

    /// Called by the main loop whenever the host OS screen lock state transitions.
    pub fn on_host_screen_lock_changed(&self, locked: bool) {
        self.on_host_screen_lock_changed_with_grace(locked, true);
    }

    pub fn on_host_screen_lock_changed_with_grace(&self, locked: bool, allow_grace_delay: bool) {
        let (act_ipad, act_web, delay, apply_now) = {
            let _lg = self.host_lock_mutex.lock().unwrap();
            let prev = self.host_screen_locked.swap(locked, Ordering::SeqCst);
            if prev == locked {
                return;
            }
            let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
            let act_ipad = self.lock_action_ipad();
            let act_web = self.lock_action_web();
            let delay = if allow_grace_delay {
                self.lock_delay_secs()
            } else {
                0
            };
            let apply_now = if locked {
                self.cancel_auto_lock_on_disconnect("host_already_locked");
                if let Ok(mut since) = self.host_locked_since.lock() {
                    *since = Some(Instant::now());
                }
                let ipad_pol = format!("{act_ipad:?}");
                let web_pol = format!("{act_web:?}");
                if act_ipad == LockAction::Keep && act_web == LockAction::Keep {
                    self.host_lock_enforced.store(false, Ordering::SeqCst);
                    crate::log_events::emit(crate::log_events::LogEvent::HostScreenLocked {
                        ipad_policy: crate::log_events::Public(&ipad_pol),
                        web_policy: crate::log_events::Public(&web_pol),
                        grace_delay_secs: crate::log_events::Public(0),
                    });
                    Some((false, ep))
                } else if delay == 0 {
                    self.host_lock_enforced.store(true, Ordering::SeqCst);
                    crate::log_events::emit(crate::log_events::LogEvent::HostScreenLocked {
                        ipad_policy: crate::log_events::Public(&ipad_pol),
                        web_policy: crate::log_events::Public(&web_pol),
                        grace_delay_secs: crate::log_events::Public(0),
                    });
                    Some((true, ep))
                } else {
                    self.host_lock_enforced.store(false, Ordering::SeqCst);
                    crate::log_events::emit(crate::log_events::LogEvent::HostScreenLocked {
                        ipad_policy: crate::log_events::Public(&ipad_pol),
                        web_policy: crate::log_events::Public(&web_pol),
                        grace_delay_secs: crate::log_events::Public(delay),
                    });
                    // Apply unenforced state for this epoch so any residual enforced flags from a
                    // superseded unlock (e.g. unlock -> rapid re-lock with grace) are cleared (P2-A3).
                    Some((false, ep))
                }
            } else {
                if let Ok(mut since) = self.host_locked_since.lock() {
                    *since = None;
                }
                self.host_lock_enforced.store(false, Ordering::SeqCst);
                info!("Host screen unlocked (lock policies: ipad={act_ipad:?}, web={act_web:?})");
                Some((false, ep))
            };
            (act_ipad, act_web, delay, apply_now)
        };
        crate::debug_trace::record(
            "lifecycle",
            "host_screen_lock",
            serde_json::json!({ "locked": locked, "policy_ipad": act_ipad, "policy_web": act_web, "delay_secs": delay }),
        );
        if let Some((enforced, ep)) = apply_now {
            self.apply_host_lock_state(enforced, ep);
        }
        if locked {
            self.notify_auto_screenshot_wake();
        }
    }

    /// Called periodically by the main loop to enforce delayed lock policies once
    /// `--on-lock-delay-secs` has elapsed while the host screen remains locked.
    pub fn tick_host_lock_policy(&self) {
        let transition = {
            let _lg = self.host_lock_mutex.lock().unwrap();
            if !self.is_host_screen_locked() {
                None
            } else if self.lock_action_ipad() == LockAction::Keep
                && self.lock_action_web() == LockAction::Keep
            {
                if self.host_lock_enforced.swap(false, Ordering::SeqCst) {
                    let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    Some((false, ep))
                } else {
                    None
                }
            } else if self.host_lock_enforced.load(Ordering::Acquire) {
                None
            } else {
                let delay = Duration::from_secs(self.lock_delay_secs());
                let elapsed_ok = self
                    .host_locked_since
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|since| since.elapsed() >= delay);
                if elapsed_ok {
                    self.host_lock_enforced.store(true, Ordering::SeqCst);
                    let ep = self.lock_state_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    Some((true, ep))
                } else {
                    None
                }
            }
        };
        if let Some((enforced, ep)) = transition {
            self.apply_host_lock_state(enforced, ep);
        }
    }

    fn apply_host_lock_state(&self, locked: bool, epoch: u64) {
        let _apply_guard = self.lock_apply_mutex.lock().unwrap();
        if self.lock_state_epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        let act_ipad = self.lock_action_ipad();
        let act_web = self.lock_action_web();

        // 1) Web lock enforcement FIRST (so if both disconnect, closing iPad doesn't spuriously spin up standalone Web).
        let web_blocking = locked && act_web == LockAction::Disconnect;
        match (locked, act_web) {
            (true, LockAction::Pause) => {
                if self.lock_state_epoch.load(Ordering::Acquire) != epoch {
                    return;
                }
                self.web_lock_disconnecting.store(false, Ordering::Release);
                if let Ok(mut g) = self.standalone_web_resume_after.lock() {
                    *g = None;
                }
                let was = self.host_lock_paused_web.swap(true, Ordering::SeqCst);
                if !was {
                    info!("Host locked (web=pause): pausing Web viewer transmission");
                }
                self.revoke_web_controller("host_locked");
                // Clear cached pre-lock IDRs and bump source epoch so unlock waits for a live
                // post-unlock IDR instead of flashing a stale pre-lock preview (P2-B2).
                self.bump_web_source_epoch();
                if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                    *lf = None;
                }
                if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                    *lf = None;
                }
                if let Ok(mut clf) = self.custom_web_last_frames.lock() {
                    clf.clear();
                }
            }
            (true, LockAction::Disconnect) => {
                if self.lock_state_epoch.load(Ordering::Acquire) != epoch {
                    return;
                }
                self.web_lock_disconnecting
                    .store(web_blocking, Ordering::Release);
                if let Ok(mut g) = self.standalone_web_resume_after.lock() {
                    *g = None;
                }
                self.host_lock_paused_web.store(false, Ordering::SeqCst);
                self.bump_web_source_epoch();
                if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                    *lf = None;
                }
                if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                    *lf = None;
                }
                if let Ok(mut clf) = self.custom_web_last_frames.lock() {
                    clf.clear();
                }
                info!("Host locked (web=disconnect): disconnecting all Web viewers and releasing standalone Web virtual display");
                self.revoke_web_controller("host_locked");
                self.kick_all_web_viewers();
            }
            (true, LockAction::Keep) | (false, _) => {
                if self.lock_state_epoch.load(Ordering::Acquire) != epoch {
                    return;
                }
                let was_web_disconnecting = self
                    .web_lock_disconnecting
                    .swap(false, Ordering::AcqRel);
                let was = self.host_lock_paused_web.swap(false, Ordering::SeqCst);
                if was || was_web_disconnecting {
                    info!("Resuming Web viewer transmission after host unlock or policy change");
                    // Bump source epoch & clear any residual cached IDRs when exiting lock-disconnect
                    // or lock-pause so reconnecting viewers always wait for a fresh post-unlock IDR (Iter-8 P1-B1).
                    self.bump_web_source_epoch();
                    if let Ok(mut lf) = self.last_ipad_web_frame.lock() {
                        *lf = None;
                    }
                    if let Ok(mut lf) = self.last_standalone_web_frame.lock() {
                        *lf = None;
                    }
                    if let Ok(mut clf) = self.custom_web_last_frames.lock() {
                        clf.clear();
                    }
                    self.request_active_keyframes();
                }
                // Always check if standalone Web capture needs to resume (covers grace-period mode/iPad transitions),
                // EXCEPT while the host screen is actively locked under a non-Keep policy (or on non-service Windows
                // where Winlogon secure desktop revokes capture access and would immediately crash FFmpeg with error 5).
                let can_capture_while_locked =
                    !cfg!(target_os = "windows") || self.backend.capabilities().secure_desktop_capture;
                if !self.is_host_screen_locked()
                    || (act_web == LockAction::Keep && can_capture_while_locked)
                {
                    self.resume_standalone_web_capture_if_needed();
                    self.resume_custom_web_captures_if_needed();
                }
            }
        }

        // 2) iPad lock enforcement
        if self.lock_state_epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        match (locked, act_ipad) {
            (true, LockAction::Pause) => {
                let was = self.host_lock_paused_ipad.swap(true, Ordering::SeqCst);
                if !was {
                    info!("Host locked (ipad=pause): pausing iPad video/cursor/input transmission while keeping sessions & virtual displays alive");
                    self.release_all_stuck_mouse_buttons();
                }
            }
            (true, LockAction::Disconnect) => {
                self.host_lock_paused_ipad.store(false, Ordering::SeqCst);
                info!("Host locked (ipad=disconnect): disconnecting all iPad sessions and releasing their virtual displays");
                self.close_all_ipad_sessions();
            }
            (true, LockAction::Keep) | (false, _) => {
                let was = self.host_lock_paused_ipad.swap(false, Ordering::SeqCst);
                if was {
                    info!("Resuming iPad video/cursor/input transmission after host unlock or policy change");
                    let now = Instant::now();
                    if let Ok(mut map) = self.sessions.lock() {
                        for sess in map.values_mut() {
                            if sess.authorized {
                                sess.last_activity = now;
                                if sess.data_detached_at.is_some() {
                                    sess.data_detached_at = Some(now);
                                }
                                if sess.capture.is_none() && sess.authorized_at.is_some() {
                                    sess.authorized_at = Some(now);
                                }
                            }
                            sess.flow.wake_streamer();
                        }
                    }
                }
            }
        }
        self.sync_capture_pause_states();
    }

    /// Synchronize true backend capture pause/resume state across standalone Web and iPad captures.
    /// In shared (follow-iPad) mode, an iPad capture is only truly paused when BOTH the iPad and
    /// all visible Web viewers are paused/absent.
    pub(super) fn sync_capture_pause_states(&self) {
        sync_capture_pause_states_inner(
            &self.standalone_web_capture,
            &self.custom_web_captures,
            &self.sessions,
            &self.web_subscribers,
            &self.web_screen_mode,
            &self.web_follow_ipad_session_id,
            &self.web_source_epoch,
            &self.last_ipad_web_frame,
            &self.host_lock_paused_ipad,
            &self.host_lock_paused_web,
            self.is_web_lock_disconnect_blocking(),
        );
    }

    /// Ask all active capture encoders to emit an immediate IDR keyframe (used for truly global
    /// transitions such as host screen unlock).
    pub fn request_active_keyframes(&self) {
        let mut handles: Vec<SharedCaptureHandle> = Vec::new();
        {
            if let Ok(standalone) = self.standalone_web_capture.lock() {
                if let Some(ref cap) = *standalone {
                    handles.push(cap.handle.clone());
                }
            }
            if let Ok(custom) = self.custom_web_captures.lock() {
                for cap in custom.values() {
                    handles.push(cap.handle.clone());
                }
            }
            if let Ok(sessions) = self.sessions.lock() {
                for sess in sessions.values() {
                    if let Some(ref cap) = sess.capture {
                        handles.push(cap.handle.clone());
                    }
                }
            }
        }
        for hdl in handles {
            if let Ok(g) = hdl.try_lock() {
                g.request_keyframe();
            }
        }
    }

    /// Ask ONLY the capture encoder backing `target_screen` (`None` = default Web stream,
    /// `Some("window:<id>")` / `Some("vd:<id>")` / `Some("ipad:<key>")` / etc.) to emit an
    /// immediate IDR keyframe, avoiding unnecessary IDR bitrate spikes on unrelated iPads or
    /// other pinned window/virtual-display streams.
    pub fn request_keyframe_for_target(&self, target_screen: Option<&str>) {
        let handle: Option<SharedCaptureHandle> = if let Some(tid) = target_screen {
            if let Some(super::ScreenTarget::Ipad(target_lower)) = super::ScreenTarget::parse(tid) {
                self.sessions.lock().ok().and_then(|sessions| {
                    sessions.values().find_map(|sess| {
                        let cap = sess.capture.as_ref()?;
                        let matches_fp = sess
                            .fingerprint
                            .as_deref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(&target_lower));
                        let matches_name = sess
                            .handshake
                            .as_ref()
                            .is_some_and(|hs| hs.name.trim().eq_ignore_ascii_case(&target_lower));
                        (matches_fp || matches_name).then(|| cap.handle.clone())
                    })
                })
            } else {
                self.custom_web_captures
                    .lock()
                    .ok()
                    .and_then(|custom| custom.get(tid).map(|c| c.handle.clone()))
            }
        } else {
            let standalone_hdl = self
                .standalone_web_capture
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|c| c.handle.clone()));
            if standalone_hdl.is_some() {
                standalone_hdl
            } else {
                let owner_id = self.web_follow_ipad_session_id.load(Ordering::Acquire);
                self.sessions.lock().ok().and_then(|sessions| {
                    if owner_id != 0 {
                        if let Some(cap) = sessions
                            .values()
                            .find(|s| s.id == owner_id)
                            .and_then(|s| s.capture.as_ref())
                        {
                            return Some(cap.handle.clone());
                        }
                    }
                    sessions
                        .values()
                        .find_map(|s| s.capture.as_ref().map(|c| c.handle.clone()))
                })
            }
        };
        if let Some(hdl) = handle {
            if let Ok(g) = hdl.try_lock() {
                g.request_keyframe();
            }
        }
    }

    /// Ask ONLY the capture encoder currently watched by `viewer_id` to emit an immediate IDR.
    pub fn request_keyframe_for_viewer(&self, viewer_id: u64) {
        let target = self.web_subscribers.lock().ok().and_then(|subs| {
            subs.iter()
                .find(|s| s.id == viewer_id)
                .map(|s| s.target_screen.clone())
        });
        if let Some(target_screen) = target {
            self.request_keyframe_for_target(target_screen.as_deref());
        }
    }

    /// Update a Web viewer's tab visibility (background tabs pause WS push & allow idle capture pause).
    pub fn set_web_viewer_visible(&self, viewer_id: u64, visible: bool) {
        let (changed, target_screen) = {
            let subs = self.web_subscribers.lock().unwrap();
            if let Some(entry) = subs.iter().find(|s| s.id == viewer_id) {
                (
                    entry.visible.swap(visible, Ordering::AcqRel) != visible,
                    entry.target_screen.clone(),
                )
            } else {
                (false, None)
            }
        };
        if changed {
            self.sync_capture_pause_states();
            if visible {
                self.request_keyframe_for_target(target_screen.as_deref());
            }
        }
    }

    /// Record a direct WebSocket viewer write latency / overwrite drop sample for standalone Web ABR.
    pub fn record_web_viewer_write_sample(&self, write_ms: u64, dropped: u64) {
        self.web_abr_accum.record_sample(write_ms, dropped);
    }

    pub(super) fn apply_low_power_to_captures(&self, enabled: bool) {
        let mut handles: Vec<SharedCaptureHandle> = Vec::new();
        {
            if let Ok(standalone) = self.standalone_web_capture.lock() {
                if let Some(ref cap) = *standalone {
                    handles.push(cap.handle.clone());
                }
            }
            if let Ok(custom) = self.custom_web_captures.lock() {
                for cap in custom.values() {
                    handles.push(cap.handle.clone());
                }
            }
            if let Ok(sessions) = self.sessions.lock() {
                for sess in sessions.values() {
                    if let Some(ref cap) = sess.capture {
                        handles.push(cap.handle.clone());
                    }
                }
            }
        }
        for hdl in handles {
            if let Ok(mut g) = hdl.lock() {
                if let Err(e) = g.set_low_power(enabled) {
                    debug!("Capture set_low_power({enabled}) failed: {e:#}");
                }
            }
        }
    }

    pub(super) fn in_wake_grace(&self) -> bool {
        self.wake_grace_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Returns `None` while at least one authorized/pending screen session, Web viewer, standalone
    /// virtual display, or continuous screenshot task is active; otherwise returns how long the
    /// process has been idle since startup or the last activity.
    pub fn idle_duration(&self) -> Option<Duration> {
        let has_sessions = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .any(|s| s.authorized || s.awaiting_confirm);
        let has_viewers = !self.web_subscribers.lock().unwrap().is_empty();
        let has_vds = self.has_standalone_virtual_displays();
        let has_auto_shot = self.is_auto_screenshot_running();
        let has_external = self.external_active_sessions.load(Ordering::Acquire) > 0;
        if has_sessions || has_viewers || has_vds || has_auto_shot || has_external {
            return None;
        }
        Some(self.last_global_activity.lock().unwrap().elapsed())
    }

}
