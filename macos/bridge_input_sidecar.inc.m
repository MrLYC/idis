// ============================================================================
// Sidecar-style iPad Touch (hide global cursor during iPad touch; restore to
// previous screen & position immediately when physical Mac mouse/trackpad moves)
// ============================================================================

static const int64_t kIDInjectedEventMagic = 0x49444953544F5543LL; // "IDISTOUC"
static os_unfair_lock gSidecarLock = OS_UNFAIR_LOCK_INIT;
static pthread_mutex_t gSidecarLifecycleMu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic BOOL gSidecarEnabled = NO;
static _Atomic BOOL gSidecarTapDemand = NO;
static _Atomic BOOL gSidecarActive = NO;
static _Atomic BOOL gSidecarTapReady = NO;
static _Atomic BOOL gSidecarBgCursorAllowed = NO;
static _Atomic BOOL gSidecarInTouchInjection = NO;
static _Atomic BOOL gSidecarCursorHidden = NO;
static _Atomic uint64_t gSidecarWarpSuppressUntilNs = 0;
static int32_t gSidecarHideCount = 0;
static uint64_t gSidecarTouchGen = 0;
static BOOL gSidecarButtonDown = NO;
static BOOL gSidecarParkedAtOrigin = NO;
static BOOL gSidecarRestoreWithoutHide = NO;
static CGPoint gSidecarSavedOrigin = {0.0, 0.0};
static CGPoint gSidecarLastHostOrigin = {0.0, 0.0};
static BOOL gSidecarHasLastHostOrigin = NO;
static CGPoint gSidecarLastPhysicalOrigin = {0.0, 0.0};
static BOOL gSidecarHasLastPhysicalOrigin = NO;
static CGPoint gSidecarLastWarpTarget = {0.0, 0.0};
static BOOL gSidecarHasLastWarpTarget = NO;
static uint64_t gSidecarRestoreGuardUntilNs = 0;
static CGPoint gSidecarRestoreOrigin = {0.0, 0.0};
static uint64_t gSidecarLastTapRetryNs = 0;

static CFMachPortRef gSidecarEventTap = NULL;
static CFRunLoopSourceRef gSidecarTapSource = NULL;
static CFRunLoopRef gSidecarTapRunLoop = NULL;
static pthread_t gSidecarTapThread;
static BOOL gSidecarTapThreadRunning = NO;

typedef uint32_t IDCGSConnectionID;
typedef IDCGSConnectionID (*IDCGSDefaultConnectionFn)(void);
typedef CGError (*IDCGSSetConnectionPropertyFn)(
    IDCGSConnectionID cid,
    IDCGSConnectionID targetCid,
    CFStringRef key,
    CFTypeRef value
);
typedef boolean_t (*IDCGCursorIsVisibleFn)(void);

static inline void id_tag_injected_event(CGEventRef ev) {
    if (ev) {
        CGEventSetIntegerValueField(ev, kCGEventSourceUserData, kIDInjectedEventMagic);
    }
}

static CGDirectDisplayID id_sidecar_display_for_point(CGPoint pt) {
    CGDirectDisplayID disp = kCGNullDirectDisplay;
    uint32_t cnt = 0;
    if (CGGetDisplaysWithPoint(pt, 1, &disp, &cnt) == kCGErrorSuccess && cnt > 0) {
        return disp;
    }
    return kCGNullDirectDisplay;
}

static BOOL id_sidecar_points_on_same_display(CGPoint a, CGPoint b) {
    CGDirectDisplayID da = id_sidecar_display_for_point(a);
    CGDirectDisplayID db = id_sidecar_display_for_point(b);
    return (da != kCGNullDirectDisplay && da == db);
}

static BOOL id_sidecar_point_in_bounds(CGRect bounds, CGPoint pt) {
    return bounds.size.width > 0.0 && bounds.size.height > 0.0
        && pt.x >= bounds.origin.x && pt.x < bounds.origin.x + bounds.size.width
        && pt.y >= bounds.origin.y && pt.y < bounds.origin.y + bounds.size.height;
}

typedef struct {
    CGPoint origin;
    BOOL activate;
    BOOL hideCursor;
} IDSidecarTouchPlan;

static IDSidecarTouchPlan id_sidecar_plan_touch(
    BOOL hasLive,
    CGPoint livePt,
    BOOL hasLastHost,
    CGPoint lastHostPt,
    BOOL hasLastPhysical,
    CGPoint lastPhysicalPt,
    CGRect targetBounds
) {
    IDSidecarTouchPlan plan = { { 0.0, 0.0 }, NO, NO };
    if (hasLive) {
        // Always anchor to the true live physical cursor position — whether it is already on the
        // touched iPad display or on another display — never a stale main-screen anchor.
        plan.origin = livePt;
        plan.activate = YES;
        plan.hideCursor = !id_sidecar_point_in_bounds(targetBounds, livePt);
        return plan;
    }
    if (hasLastHost && !id_sidecar_point_in_bounds(targetBounds, lastHostPt)) {
        plan.origin = lastHostPt;
        plan.activate = YES;
        plan.hideCursor = YES;
        return plan;
    }
    if (hasLastPhysical && !id_sidecar_point_in_bounds(targetBounds, lastPhysicalPt)) {
        plan.origin = lastPhysicalPt;
        plan.activate = YES;
        plan.hideCursor = YES;
    }
    return plan;
}

static CGPoint id_sidecar_apply_clamped_delta(CGPoint origin, double dx, double dy) {
    // Clamp per-event HID delta so a stale cross-display warp echo can never fling the cursor
    // back off the origin display onto the virtual/iPad display.
    double cdx = fmax(-48.0, fmin(48.0, isfinite(dx) ? dx : 0.0));
    double cdy = fmax(-48.0, fmin(48.0, isfinite(dy) ? dy : 0.0));
    CGPoint pt = CGPointMake(origin.x + cdx, origin.y + cdy);
    CGDirectDisplayID disp = id_sidecar_display_for_point(origin);
    if (disp != kCGNullDirectDisplay) {
        CGRect b = CGDisplayBounds(disp);
        if (b.size.width > 1.0 && b.size.height > 1.0) {
            pt.x = fmax(b.origin.x, fmin(b.origin.x + b.size.width - 1.0, pt.x));
            pt.y = fmax(b.origin.y, fmin(b.origin.y + b.size.height - 1.0, pt.y));
        }
    }
    return pt;
}

static void id_sidecar_warp_to_point(CGPoint pt) {
    id_disable_local_warp_suppression();
    CGDirectDisplayID disp = id_sidecar_display_for_point(pt);
    if (disp != kCGNullDirectDisplay) {
        CGRect b = CGDisplayBounds(disp);
        if (b.size.width > 0.0 && b.size.height > 0.0) {
            CGPoint localPt = CGPointMake(pt.x - b.origin.x, pt.y - b.origin.y);
            CGDisplayMoveCursorToPoint(disp, localPt);
        }
    }
    CGWarpMouseCursorPosition(pt);
    CGAssociateMouseAndMouseCursorPosition(true);
}

static dispatch_queue_t id_sidecar_park_queue(void) {
    static dispatch_once_t once;
    static dispatch_queue_t q = NULL;
    dispatch_once(&once, ^{
        q = dispatch_queue_create("com.idis.sidecar.park", DISPATCH_QUEUE_SERIAL);
    });
    return q;
}

static BOOL id_sidecar_has_gui_session(void) {
    CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
    if (!sess) {
        return NO;
    }
    CFRelease(sess);
    return YES;
}

static void id_sidecar_show_cursor_locked(void) {
    while (gSidecarHideCount > 0) {
        CGDisplayShowCursor(CGMainDisplayID());
        gSidecarHideCount--;
    }
    atomic_store_explicit(&gSidecarCursorHidden, NO, memory_order_release);
}

static void id_sidecar_atexit_restore(void) {
    os_unfair_lock_lock(&gSidecarLock);
    atomic_store_explicit(&gSidecarActive, NO, memory_order_release);
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

static BOOL id_sidecar_enable_background_cursor_control(void) {
    if (atomic_load_explicit(&gSidecarBgCursorAllowed, memory_order_acquire)) {
        return YES;
    }
    static dispatch_once_t atexitOnce;
    dispatch_once(&atexitOnce, ^{
        atexit(id_sidecar_atexit_restore);
    });
    IDCGSDefaultConnectionFn defaultConn =
        (IDCGSDefaultConnectionFn)dlsym(RTLD_DEFAULT, "_CGSDefaultConnection");
    if (!defaultConn) {
        defaultConn = (IDCGSDefaultConnectionFn)dlsym(RTLD_DEFAULT, "CGSMainConnectionID");
    }
    if (!defaultConn) {
        defaultConn = (IDCGSDefaultConnectionFn)dlsym(RTLD_DEFAULT, "SLSMainConnectionID");
    }
    IDCGSSetConnectionPropertyFn setProp =
        (IDCGSSetConnectionPropertyFn)dlsym(RTLD_DEFAULT, "CGSSetConnectionProperty");
    if (!setProp) {
        setProp = (IDCGSSetConnectionPropertyFn)dlsym(RTLD_DEFAULT, "SLSSetConnectionProperty");
    }
    if (defaultConn && setProp) {
        IDCGSConnectionID cid = defaultConn();
        if (cid != 0) {
            CGError err = setProp(cid, cid, CFSTR("SetsCursorInBackground"), kCFBooleanTrue);
            BOOL allowed = (err == kCGErrorSuccess);
            if (allowed) {
                atomic_store_explicit(&gSidecarBgCursorAllowed, YES, memory_order_release);
            }
            id_diag_log("sidecar_bg_cursor", @"cid=%u err=%d allowed=%d", cid, (int)err, allowed ? 1 : 0);
            return allowed;
        }
    } else {
        id_diag_log("sidecar_bg_cursor", @"symbols_unavailable");
    }
    return NO;
}

static BOOL id_sidecar_is_os_cursor_visible(void) {
    static dispatch_once_t once;
    static IDCGCursorIsVisibleFn fn = NULL;
    dispatch_once(&once, ^{
        fn = (IDCGCursorIsVisibleFn)dlsym(RTLD_DEFAULT, "CGCursorIsVisible");
    });
    return fn ? (fn() != 0) : NO;
}

static void id_sidecar_hide_cursor_locked(void) {
    if (gSidecarRestoreWithoutHide) {
        return;
    }
    if (!atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        return;
    }
    if (!id_sidecar_enable_background_cursor_control()) {
        return;
    }
    if (gSidecarHideCount == 0) {
        CGDisplayHideCursor(CGMainDisplayID());
        gSidecarHideCount = 1;
    } else if (id_sidecar_is_os_cursor_visible()) {
        // WindowServer or a newly activated foreground app / Spaces transition unhid the cursor
        // while we are still in Sidecar touch mode: drain any stale hide count and perform a clean
        // 0 -> 1 hide transition so repeated Space switches never exhaust the hide cap.
        while (gSidecarHideCount > 0) {
            CGDisplayShowCursor(CGMainDisplayID());
            gSidecarHideCount--;
        }
        CGDisplayHideCursor(CGMainDisplayID());
        gSidecarHideCount = 1;
    }
    atomic_store_explicit(&gSidecarCursorHidden, YES, memory_order_release);
}

static void id_sidecar_arm_warp_suppress(uint64_t durationMs) {
    uint64_t untilNs = id_monotonic_ns() + (durationMs * NSEC_PER_MSEC);
    atomic_store_explicit(&gSidecarWarpSuppressUntilNs, untilNs, memory_order_release);
}

static void id_sidecar_arm_warp_suppress_at(uint64_t durationMs, CGPoint targetPt) {
    os_unfair_lock_lock(&gSidecarLock);
    gSidecarLastWarpTarget = targetPt;
    gSidecarHasLastWarpTarget = YES;
    os_unfair_lock_unlock(&gSidecarLock);
    id_sidecar_arm_warp_suppress(durationMs);
}

static void id_sidecar_schedule_hide_reassert(uint64_t expectedGen, uint64_t delayMs) {
    if (!atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        return;
    }
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)),
        id_sidecar_park_queue(),
        ^{
            os_unfair_lock_lock(&gSidecarLock);
            if (atomic_load_explicit(&gSidecarActive, memory_order_acquire) &&
                gSidecarTouchGen == expectedGen &&
                !gSidecarButtonDown) {
                id_sidecar_hide_cursor_locked();
            }
            os_unfair_lock_unlock(&gSidecarLock);
        }
    );
}

static void id_sidecar_schedule_park_at_origin(uint64_t expectedGen, uint64_t delayMs) {
    if (!atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        return;
    }
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)),
        id_sidecar_park_queue(),
        ^{
            os_unfair_lock_lock(&gSidecarLock);
            if (atomic_load_explicit(&gSidecarActive, memory_order_acquire) &&
                gSidecarTouchGen == expectedGen &&
                !gSidecarButtonDown) {
                CGPoint origin = gSidecarSavedOrigin;
                BOOL withoutHide = gSidecarRestoreWithoutHide;
                atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
                if (!withoutHide) {
                    id_sidecar_hide_cursor_locked();
                }
                id_sidecar_warp_to_point(origin);
                if (withoutHide) {
                    atomic_store_explicit(&gSidecarActive, NO, memory_order_release);
                    gSidecarRestoreWithoutHide = NO;
                    id_sidecar_show_cursor_locked();
                } else {
                    id_sidecar_hide_cursor_locked();
                }
                gSidecarParkedAtOrigin = YES;
                gSidecarLastWarpTarget = origin;
                gSidecarHasLastWarpTarget = YES;
                id_sidecar_arm_warp_suppress(35);
                atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
            }
            os_unfair_lock_unlock(&gSidecarLock);
        }
    );
}

static void id_sidecar_handle_tap_disabled(CGEventType type) {
    os_unfair_lock_lock(&gSidecarLock);
    CFMachPortRef tap = gSidecarEventTap;
    if (tap) {
        CFRetain(tap);
    }
    BOOL wasActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
    if (tap) {
        CGEventTapEnable(tap, true);
        CFRelease(tap);
    }
    id_diag_log("sidecar_tap_reenabled", @"type=%u was_active=%d", (unsigned)type, wasActive ? 1 : 0);
}

static BOOL id_sidecar_should_suppress_post_warp_echo(CGEventRef event, double dx, double dy, BOOL active) {
    // Suppress brief post-warp WindowServer async cross-display / Space-switch mouse-moved echoes:
    // - small drift (< 18px),
    // - synthetic cross-display warp jumps (> 120px in a single event, e.g. Main -> iPad),
    // - or echoes landing right on the synthetic warp target.
    uint64_t suppressUntil = atomic_load_explicit(&gSidecarWarpSuppressUntilNs, memory_order_acquire);
    if (suppressUntil == 0 || id_monotonic_ns() > suppressUntil) {
        return NO;
    }
    double deltaMag = fabs(dx) + fabs(dy);
    CGPoint evLoc = CGEventGetLocation(event);
    BOOL nearWarpTarget = NO;
    os_unfair_lock_lock(&gSidecarLock);
    if (gSidecarHasLastWarpTarget) {
        double warpDist = fabs(evLoc.x - gSidecarLastWarpTarget.x) + fabs(evLoc.y - gSidecarLastWarpTarget.y);
        nearWarpTarget = (warpDist <= 24.0);
    }
    os_unfair_lock_unlock(&gSidecarLock);
    if (active) {
        return (deltaMag < 2.0 || deltaMag > 120.0 || (nearWarpTarget && deltaMag < 6.0));
    }
    // Do not let non-sidecar synthetic warp echoes (e.g. Web remote control) poison
    // gSidecarLastPhysicalOrigin.
    return (nearWarpTarget || deltaMag > 120.0);
}

static BOOL id_sidecar_is_pointer_event(CGEventType type) {
    return (type == kCGEventMouseMoved ||
            type == kCGEventLeftMouseDown ||
            type == kCGEventLeftMouseDragged ||
            type == kCGEventRightMouseDown ||
            type == kCGEventRightMouseDragged ||
            type == kCGEventOtherMouseDown ||
            type == kCGEventOtherMouseDragged);
}

static void id_sidecar_record_inactive_pointer_event(CGEventType type, CGEventRef event, double dx, double dy) {
    // Post-restore guard (80ms): if physical mouse moved before the silent park-back completed,
    // queued HID trackpad/mouse events already carrying stale iPad coordinates must not pull
    // the cursor back onto the iPad display.
    if (!id_sidecar_is_pointer_event(type)) {
        return;
    }
    uint64_t nowNs = id_monotonic_ns();
    CGPoint evLoc = CGEventGetLocation(event);
    CGRect mainBounds = CGDisplayBounds(CGMainDisplayID());
    os_unfair_lock_lock(&gSidecarLock);
    if (gSidecarRestoreGuardUntilNs != 0) {
        if (nowNs <= gSidecarRestoreGuardUntilNs) {
            double dist = fabs(evLoc.x - gSidecarRestoreOrigin.x) + fabs(evLoc.y - gSidecarRestoreOrigin.y);
            double deltaMag = fabs(dx) + fabs(dy);
            BOOL wrongDisp = !id_sidecar_points_on_same_display(evLoc, gSidecarRestoreOrigin);
            CGPoint expected = CGPointMake(gSidecarRestoreOrigin.x + dx, gSidecarRestoreOrigin.y + dy);
            double echoDist = fabs(evLoc.x - expected.x) + fabs(evLoc.y - expected.y);
            BOOL zeroDelta = (deltaMag < 0.001);
            // Only snap back stale queued HID echoes generated BEFORE the restore warp (their
            // location does not match restoreOrigin + physical delta). A genuine physical flick
            // across the display boundary matches expected and must never be pulled back.
            BOOL isStaleEcho = zeroDelta || (echoDist > 48.0 && echoDist > deltaMag * 0.35);
            if ((wrongDisp || dist > 120.0) && isStaleEcho) {
                gSidecarRestoreOrigin = id_sidecar_apply_clamped_delta(gSidecarRestoreOrigin, dx, dy);
                CGPoint clamped = gSidecarRestoreOrigin;
                id_sidecar_warp_to_point(clamped);
                CGEventSetLocation(event, clamped);
                evLoc = clamped;
            } else {
                gSidecarRestoreOrigin = evLoc;
                if (wrongDisp) {
                    gSidecarRestoreGuardUntilNs = 0;
                }
            }
        } else {
            gSidecarRestoreGuardUntilNs = 0;
        }
    }
    gSidecarLastPhysicalOrigin = evLoc;
    gSidecarHasLastPhysicalOrigin = YES;
    if (CGRectContainsPoint(mainBounds, evLoc)) {
        gSidecarLastHostOrigin = evLoc;
        gSidecarHasLastHostOrigin = YES;
    }
    os_unfair_lock_unlock(&gSidecarLock);
}

static void id_sidecar_restore_on_physical_input(CGEventType type, CGEventRef event, double dx, double dy) {
    uint64_t nowNs = id_monotonic_ns();
    os_unfair_lock_lock(&gSidecarLock);
    BOOL stillActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
    CGPoint origin = gSidecarSavedOrigin;
    BOOL parked = gSidecarParkedAtOrigin;
    BOOL wasWithoutHide = gSidecarRestoreWithoutHide;
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    if (stillActive) {
        if (!parked) {
            CGPoint evLoc = CGEventGetLocation(event);
            BOOL movedOffOriginDisp = !id_sidecar_points_on_same_display(evLoc, origin);
            if (wasWithoutHide && movedOffOriginDisp) {
                gSidecarRestoreGuardUntilNs = 0;
            } else {
                CGPoint restored = origin;
                if (type == kCGEventMouseMoved ||
                    type == kCGEventLeftMouseDragged ||
                    type == kCGEventRightMouseDragged ||
                    type == kCGEventOtherMouseDragged) {
                    restored = id_sidecar_apply_clamped_delta(origin, dx, dy);
                }
                gSidecarRestoreOrigin = restored;
                gSidecarRestoreGuardUntilNs = nowNs + (120ULL * NSEC_PER_MSEC);
                id_sidecar_warp_to_point(restored);
                CGEventSetLocation(event, restored);
            }
        } else {
            // Cursor is already parked at Mac origin; let the physical move proceed naturally
            // without warping, and arm a brief guard if the event still carried a stale display/point.
            CGPoint evLoc = CGEventGetLocation(event);
            double dist = fabs(evLoc.x - origin.x) + fabs(evLoc.y - origin.y);
            BOOL wrongDisp = !id_sidecar_points_on_same_display(evLoc, origin);
            if (wrongDisp || dist > 120.0) {
                CGPoint restored = id_sidecar_apply_clamped_delta(origin, dx, dy);
                gSidecarRestoreOrigin = restored;
                gSidecarRestoreGuardUntilNs = nowNs + (120ULL * NSEC_PER_MSEC);
                id_sidecar_warp_to_point(restored);
                CGEventSetLocation(event, restored);
            } else {
                gSidecarRestoreGuardUntilNs = 0;
            }
        }
    }
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

static CGEventRef id_sidecar_event_tap_cb(
    CGEventTapProxy proxy,
    CGEventType type,
    CGEventRef event,
    void *userInfo
) {
    (void)proxy;
    (void)userInfo;

    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        id_sidecar_handle_tap_disabled(type);
        return event;
    }

    // Ignore events synthesized by idis itself.
    if (CGEventGetIntegerValueField(event, kCGEventSourceUserData) == kIDInjectedEventMagic) {
        return event;
    }

    // While idis is synchronously warping/posting a touch event, ignore synthetic WindowServer
    // mouse-moved echoes so they never prematurely terminate Sidecar hidden mode.
    if (type == kCGEventMouseMoved &&
        atomic_load_explicit(&gSidecarInTouchInjection, memory_order_acquire)) {
        return event;
    }

    double dx = CGEventGetDoubleValueField(event, kCGMouseEventDeltaX);
    double dy = CGEventGetDoubleValueField(event, kCGMouseEventDeltaY);
    BOOL active = atomic_load_explicit(&gSidecarActive, memory_order_acquire);

    if (type == kCGEventMouseMoved &&
        id_sidecar_should_suppress_post_warp_echo(event, dx, dy, active)) {
        return event;
    }

    if (!active) {
        id_sidecar_record_inactive_pointer_event(type, event, dx, dy);
        return event;
    }

    if (type == kCGEventMouseMoved && fabs(dx) < 0.001 && fabs(dy) < 0.001) {
        // Ignore zero-delta synthetic mouse-moved echoes triggered by CGWarpMouseCursorPosition.
        return event;
    }

    id_sidecar_restore_on_physical_input(type, event, dx, dy);
    return event;
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    BOOL ready;
    BOOL startedOk;
} IDSidecarTapStartCtx;

static void id_sidecar_signal_start(IDSidecarTapStartCtx *ctx, BOOL ok) {
    pthread_mutex_lock(&ctx->mu);
    ctx->startedOk = ok;
    ctx->ready = YES;
    pthread_cond_signal(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);
}

static void *id_sidecar_tap_thread_main(void *arg) {
    IDSidecarTapStartCtx *ctx = (IDSidecarTapStartCtx *)arg;
    @autoreleasepool {
        CGEventMask mask =
            CGEventMaskBit(kCGEventMouseMoved) |
            CGEventMaskBit(kCGEventLeftMouseDown) |
            CGEventMaskBit(kCGEventLeftMouseDragged) |
            CGEventMaskBit(kCGEventRightMouseDown) |
            CGEventMaskBit(kCGEventRightMouseDragged) |
            CGEventMaskBit(kCGEventOtherMouseDown) |
            CGEventMaskBit(kCGEventOtherMouseDragged) |
            CGEventMaskBit(kCGEventScrollWheel);

        CFMachPortRef tap = CGEventTapCreate(
            kCGSessionEventTap,
            kCGHeadInsertEventTap,
            kCGEventTapOptionDefault,
            mask,
            id_sidecar_event_tap_cb,
            NULL
        );
        if (!tap) {
            id_diag_log("sidecar_tap_failed", @"CGEventTapCreate returned NULL");
            id_sidecar_signal_start(ctx, NO);
            return NULL;
        }

        CFRunLoopSourceRef src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0);
        CFRunLoopRef rl = CFRunLoopGetCurrent();
        if (!src || !rl) {
            if (src) CFRelease(src);
            CFMachPortInvalidate(tap);
            CFRelease(tap);
            id_sidecar_signal_start(ctx, NO);
            return NULL;
        }

        CFRetain(rl);
        CFRunLoopAddSource(rl, src, kCFRunLoopCommonModes);
        CGEventTapEnable(tap, true);

        os_unfair_lock_lock(&gSidecarLock);
        gSidecarEventTap = tap;
        gSidecarTapSource = src;
        gSidecarTapRunLoop = rl;
        atomic_store_explicit(&gSidecarTapReady, YES, memory_order_release);
        os_unfair_lock_unlock(&gSidecarLock);

        id_sidecar_signal_start(ctx, YES);

        CFRunLoopRun();

        os_unfair_lock_lock(&gSidecarLock);
        atomic_store_explicit(&gSidecarTapReady, NO, memory_order_release);
        atomic_store_explicit(&gSidecarActive, NO, memory_order_release);
        gSidecarButtonDown = NO;
        gSidecarParkedAtOrigin = NO;
        gSidecarRestoreWithoutHide = NO;
        gSidecarTouchGen++;
        gSidecarRestoreGuardUntilNs = 0;
        id_sidecar_show_cursor_locked();
        CFMachPortRef oldTap = gSidecarEventTap;
        CFRunLoopSourceRef oldSrc = gSidecarTapSource;
        CFRunLoopRef oldRl = gSidecarTapRunLoop;
        gSidecarEventTap = NULL;
        gSidecarTapSource = NULL;
        gSidecarTapRunLoop = NULL;
        os_unfair_lock_unlock(&gSidecarLock);

        if (oldTap) {
            CGEventTapEnable(oldTap, false);
            CFMachPortInvalidate(oldTap);
        }
        if (oldRl && oldSrc) {
            CFRunLoopRemoveSource(oldRl, oldSrc, kCFRunLoopCommonModes);
        }
        if (oldSrc) CFRelease(oldSrc);
        if (oldTap) CFRelease(oldTap);
        if (oldRl) CFRelease(oldRl);
    }
    return NULL;
}

static BOOL id_sidecar_ensure_tap_started(void) {
    if (atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        return YES;
    }
    if (!id_sidecar_has_gui_session() || !AXIsProcessTrusted()) {
        return NO;
    }
    pthread_mutex_lock(&gSidecarLifecycleMu);
    if (atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        pthread_mutex_unlock(&gSidecarLifecycleMu);
        return YES;
    }
    if (gSidecarTapThreadRunning) {
        // Previous thread exited without clearing flag or is tearing down; reap cleanly.
        pthread_t prev = gSidecarTapThread;
        gSidecarTapThreadRunning = NO;
        pthread_mutex_unlock(&gSidecarLifecycleMu);
        pthread_join(prev, NULL);
        pthread_mutex_lock(&gSidecarLifecycleMu);
        if (atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
            pthread_mutex_unlock(&gSidecarLifecycleMu);
            return YES;
        }
    }
    uint64_t nowNs = id_monotonic_ns();
    if (gSidecarLastTapRetryNs != 0 && (nowNs - gSidecarLastTapRetryNs) < (3000ULL * NSEC_PER_MSEC)) {
        pthread_mutex_unlock(&gSidecarLifecycleMu);
        return NO;
    }
    gSidecarLastTapRetryNs = nowNs;

    IDSidecarTapStartCtx ctx;
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    ctx.ready = NO;
    ctx.startedOk = NO;
    int rc = pthread_create(&gSidecarTapThread, NULL, id_sidecar_tap_thread_main, &ctx);
    if (rc != 0) {
        pthread_cond_destroy(&ctx.cv);
        pthread_mutex_destroy(&ctx.mu);
        pthread_mutex_unlock(&gSidecarLifecycleMu);
        return NO;
    }
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.ready) {
        pthread_cond_wait(&ctx.cv, &ctx.mu);
    }
    BOOL startedOk = ctx.startedOk;
    pthread_mutex_unlock(&ctx.mu);
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);

    if (startedOk) {
        gSidecarTapThreadRunning = YES;
        gSidecarLastTapRetryNs = 0;
        pthread_mutex_unlock(&gSidecarLifecycleMu);
        return YES;
    }
    pthread_t failedTh = gSidecarTapThread;
    pthread_mutex_unlock(&gSidecarLifecycleMu);
    pthread_join(failedTh, NULL);
    return NO;
}

static void id_sidecar_stop_tap(void) {
    pthread_mutex_lock(&gSidecarLifecycleMu);
    BOOL running = gSidecarTapThreadRunning;
    pthread_t th = gSidecarTapThread;
    gSidecarTapThreadRunning = NO;
    gSidecarLastTapRetryNs = 0;

    os_unfair_lock_lock(&gSidecarLock);
    CFRunLoopRef rl = gSidecarTapRunLoop;
    if (rl) {
        CFRetain(rl);
    }
    atomic_store_explicit(&gSidecarTapReady, NO, memory_order_release);
    os_unfair_lock_unlock(&gSidecarLock);

    if (rl) {
        CFRunLoopStop(rl);
        CFRelease(rl);
    }
    pthread_mutex_unlock(&gSidecarLifecycleMu);

    if (running) {
        pthread_join(th, NULL);
    }
}

void id_macos_restore_sidecar_cursor(void) {
    os_unfair_lock_lock(&gSidecarLock);
    BOOL wasActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
    CGPoint origin = gSidecarSavedOrigin;
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    atomic_store_explicit(&gSidecarWarpSuppressUntilNs, 0, memory_order_release);
    if (wasActive) {
        id_sidecar_warp_to_point(origin);
    }
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

void id_macos_finish_sidecar_hotkey(void) {
    if (!atomic_load_explicit(&gSidecarTapReady, memory_order_acquire)) {
        return;
    }
    os_unfair_lock_lock(&gSidecarLock);
    BOOL isActive = atomic_load_explicit(&gSidecarActive, memory_order_acquire);
    uint64_t gen = gSidecarTouchGen;
    if (isActive && !gSidecarButtonDown) {
        id_sidecar_arm_warp_suppress(45);
        id_sidecar_hide_cursor_locked();
    }
    os_unfair_lock_unlock(&gSidecarLock);
    if (isActive) {
        // Park cursor back to Mac origin after WindowServer processes the hotkey, and re-assert
        // cursor hiding across the macOS Spaces transition animation (~300-500ms) where Dock /
        // newly activated apps may otherwise unhide the cursor.
        id_sidecar_schedule_park_at_origin(gen, 70);
        id_sidecar_schedule_hide_reassert(gen, 180);
        id_sidecar_schedule_hide_reassert(gen, 320);
        id_sidecar_schedule_hide_reassert(gen, 520);
    }
}

void id_macos_set_sidecar_touch_enabled(int32_t enabled) {
    BOOL on = (enabled != 0);
    atomic_store_explicit(&gSidecarEnabled, on, memory_order_release);
    if (on) {
        if (atomic_load_explicit(&gSidecarTapDemand, memory_order_acquire)) {
            (void)id_sidecar_ensure_tap_started();
        }
    } else {
        id_macos_restore_sidecar_cursor();
        id_sidecar_stop_tap();
    }
}

void id_macos_set_sidecar_tap_active(int32_t active) {
    BOOL on = (active != 0);
    atomic_store_explicit(&gSidecarTapDemand, on, memory_order_release);
    if (on) {
        if (atomic_load_explicit(&gSidecarEnabled, memory_order_acquire)) {
            (void)id_sidecar_ensure_tap_started();
        }
    } else {
        // Idle standby (no connected iPad or Web viewer): tear down CGEventTap so idis never
        // sits in macOS WindowServer's live MouseMoved/ScrollWheel input path while idle.
        id_macos_restore_sidecar_cursor();
        id_sidecar_stop_tap();
    }
}

int32_t id_macos_sidecar_tap_ready(void) {
    if (atomic_load_explicit(&gSidecarTapDemand, memory_order_acquire)) {
        return atomic_load_explicit(&gSidecarTapReady, memory_order_acquire) ? 1 : 0;
    }
    // When idle the CGEventTap is intentionally parked; report readiness based on Accessibility
    // trust so diagnostics never cries wolf during idle standby while still catching missing TCC.
    return (!id_sidecar_has_gui_session() || AXIsProcessTrusted()) ? 1 : 0;
}

static void id_sidecar_clear_for_non_sidecar_input(
    CGDirectDisplayID targetDisplay,
    CGRect targetBounds,
    CGPoint targetPt,
    BOOL hasTargetPt
) {
    CGPoint curLoc = CGPointZero;
    BOOL hasCur = NO;
    CGDirectDisplayID mainDisp = CGMainDisplayID();
    if (targetDisplay != mainDisp) {
        CGEventRef curEv = CGEventCreate(NULL);
        if (curEv) {
            curLoc = CGEventGetLocation(curEv);
            CFRelease(curEv);
            hasCur = YES;
        }
    }
    os_unfair_lock_lock(&gSidecarLock);
    BOOL wasActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
    if (targetDisplay == mainDisp && hasTargetPt) {
        // Web remote control operating on the primary display: record as the latest main-screen origin.
        gSidecarLastHostOrigin = targetPt;
        gSidecarHasLastHostOrigin = YES;
    } else if (targetDisplay != mainDisp) {
        // Web remote control operating on a secondary/virtual display: preserve the previous
        // main-screen origin and keep a visible Sidecar return anchor when Sidecar mode is enabled,
        // so moving the physical Mac mouse always snaps back to the primary display.
        if (wasActive && !CGRectContainsPoint(targetBounds, gSidecarSavedOrigin)) {
            gSidecarLastHostOrigin = gSidecarSavedOrigin;
            gSidecarHasLastHostOrigin = YES;
        } else if (hasCur && !CGRectContainsPoint(targetBounds, curLoc)) {
            gSidecarLastHostOrigin = curLoc;
            gSidecarHasLastHostOrigin = YES;
        }
        if (atomic_load_explicit(&gSidecarEnabled, memory_order_acquire) &&
            (atomic_load_explicit(&gSidecarTapReady, memory_order_acquire) || id_sidecar_ensure_tap_started()) &&
            gSidecarHasLastHostOrigin &&
            !CGRectContainsPoint(targetBounds, gSidecarLastHostOrigin)) {
            gSidecarSavedOrigin = gSidecarLastHostOrigin;
            atomic_store_explicit(&gSidecarActive, YES, memory_order_release);
        }
    }
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

static uint64_t id_sidecar_begin_touch_if_needed(
    CGRect targetBounds,
    BOOL buttonDown,
    BOOL *outFallbackRestore,
    CGPoint *outFallbackOrigin
) {
    if (outFallbackRestore) *outFallbackRestore = NO;
    BOOL tapReady = id_sidecar_ensure_tap_started();
    CGPoint curLoc = CGPointZero;
    BOOL hasCur = NO;
    if (!atomic_load_explicit(&gSidecarActive, memory_order_acquire)) {
        CGEventRef curEv = CGEventCreate(NULL);
        if (curEv) {
            curLoc = CGEventGetLocation(curEv);
            CFRelease(curEv);
            hasCur = YES;
        }
    }
    CGRect mainBounds = CGDisplayBounds(CGMainDisplayID());
    os_unfair_lock_lock(&gSidecarLock);
    gSidecarRestoreGuardUntilNs = 0;
    if (!atomic_load_explicit(&gSidecarActive, memory_order_acquire)) {
        IDSidecarTouchPlan plan = id_sidecar_plan_touch(
            hasCur, curLoc,
            gSidecarHasLastHostOrigin, gSidecarLastHostOrigin,
            gSidecarHasLastPhysicalOrigin, gSidecarLastPhysicalOrigin,
            targetBounds
        );
        gSidecarRestoreWithoutHide = NO;
        if (plan.activate) {
            gSidecarSavedOrigin = plan.origin;
            gSidecarRestoreWithoutHide = !plan.hideCursor;
            if (hasCur && id_sidecar_point_in_bounds(mainBounds, curLoc)) {
                gSidecarLastHostOrigin = curLoc;
                gSidecarHasLastHostOrigin = YES;
            }
            atomic_store_explicit(&gSidecarActive, YES, memory_order_release);
        }
    }
    gSidecarTouchGen++;
    uint64_t gen = gSidecarTouchGen;
    gSidecarButtonDown = buttonDown;
    gSidecarParkedAtOrigin = NO;
    if (tapReady) {
        id_sidecar_hide_cursor_locked();
    } else if (atomic_load_explicit(&gSidecarActive, memory_order_acquire)) {
        // Fallback when CGEventTap is unavailable: never hide cursor; caller warps back after click/scroll.
        if (outFallbackRestore) *outFallbackRestore = YES;
        if (outFallbackOrigin) *outFallbackOrigin = gSidecarSavedOrigin;
    }
    os_unfair_lock_unlock(&gSidecarLock);
    return gen;
}

static void id_sidecar_reassert_hidden_after_post(BOOL useSidecar, BOOL fallbackRestore) {
    if (!useSidecar || fallbackRestore) {
        return;
    }
    os_unfair_lock_lock(&gSidecarLock);
    if (atomic_load_explicit(&gSidecarActive, memory_order_acquire)) {
        id_sidecar_hide_cursor_locked();
    }
    os_unfair_lock_unlock(&gSidecarLock);
}

static void id_sidecar_finish_fallback_restore(BOOL shouldRestore, CGPoint origin) {
    if (!shouldRestore) {
        return;
    }
    os_unfair_lock_lock(&gSidecarLock);
    atomic_store_explicit(&gSidecarActive, NO, memory_order_release);
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarRestoreWithoutHide = NO;
    gSidecarTouchGen++;
    id_sidecar_warp_to_point(origin);
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

int32_t id_macos_move_cursor_to_display(void *handle, int32_t sidecar_touch) {
    if (!handle) {
        return 0;
    }
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
    BOOL usedFallback = NO;
    CGRect bounds = id_resolve_display_bounds(ctrl, targetDisplay, &usedFallback);
    if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) {
        return 0;
    }
    BOOL alreadyInside = NO;
    CGEventRef curEv = CGEventCreate(NULL);
    if (curEv) {
        CGPoint curLoc = CGEventGetLocation(curEv);
        CFRelease(curEv);
        alreadyInside = CGRectContainsPoint(bounds, curLoc);
    }
    BOOL useSidecar = (sidecar_touch != 0);
    BOOL fallbackRestore = NO;
    uint64_t touchGen = 0;
    if (useSidecar) {
        touchGen = id_sidecar_begin_touch_if_needed(bounds, NO, &fallbackRestore, NULL);
    } else {
        id_sidecar_clear_for_non_sidecar_input(targetDisplay, bounds, CGPointZero, NO);
    }
    if (alreadyInside) {
        if (useSidecar && !fallbackRestore) {
            id_sidecar_arm_warp_suppress(45);
            id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
            id_sidecar_schedule_park_at_origin(touchGen, 100);
        }
        return 0;
    }
    CGPoint localPt = CGPointMake(bounds.size.width * 0.5, bounds.size.height * 0.5);
    CGPoint globalPt = CGPointMake(bounds.origin.x + localPt.x, bounds.origin.y + localPt.y);
    ctrl->_lastInputLocalX = localPt.x;
    ctrl->_lastInputLocalY = localPt.y;
    ctrl->_hasLastInputPoint = YES;
    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    id_warp_cursor_to_display(targetDisplay, localPt, globalPt, usedFallback);
    if (!useSidecar) {
        CGEventRef move = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, globalPt, kCGMouseButtonLeft);
        if (move) {
            id_tag_injected_event(move);
            CGEventPost(kCGHIDEventTap, move);
            CFRelease(move);
        }
    }
    id_sidecar_arm_warp_suppress_at(80, globalPt);
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
    // Give WindowServer a brief moment to register the pointer on this display before hotkey injection.
    usleep(15000);
    if (useSidecar && !fallbackRestore) {
        id_sidecar_schedule_park_at_origin(touchGen, 100);
    }
    return fallbackRestore ? 1 : 0;
}

typedef struct {
    CGDirectDisplayID targetDisplay;
    BOOL usedFallback;
    CGRect bounds;
    CGPoint localPt;
    CGPoint globalPt;
} IDMouseTarget;

static CGEventSourceRef id_injected_mouse_event_source(void) {
    static dispatch_once_t once;
    static CGEventSourceRef src = NULL;
    dispatch_once(&once, ^{
        src = CGEventSourceCreate(kCGEventSourceStatePrivate);
        if (src) {
            CGEventSourceSetLocalEventsSuppressionInterval(src, 0.0);
        }
    });
    return src;
}

static void id_post_tagged_mouse_event(
    CGEventTapLocation tap,
    CGEventType evType,
    CGPoint pt,
    CGMouseButton button,
    int64_t clickState
) {
    CGEventRef ev = CGEventCreateMouseEvent(id_injected_mouse_event_source(), evType, pt, button);
    if (!ev) {
        return;
    }
    id_tag_injected_event(ev);
    if (clickState > 0) {
        CGEventSetIntegerValueField(ev, kCGMouseEventClickState, clickState);
    }
    CGEventPost(tap, ev);
    CFRelease(ev);
}

static void id_sidecar_complete_post(
    BOOL useSidecar,
    BOOL fallbackRestore,
    CGPoint fallbackOrigin,
    uint64_t touchGen,
    BOOL finishTouch,
    uint64_t parkDelayMs
) {
    id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
    if (!finishTouch) {
        return;
    }
    if (useSidecar && !fallbackRestore) {
        id_sidecar_schedule_park_at_origin(touchGen, parkDelayMs);
    }
    id_sidecar_finish_fallback_restore(fallbackRestore, fallbackOrigin);
}

static BOOL id_resolve_mouse_target(
    IDCaptureController *ctrl,
    uint32_t video_w,
    uint32_t video_h,
    int32_t kind,
    double x,
    double y,
    int32_t sidecar_touch,
    IDMouseTarget *outTarget
) {
    uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
    BOOL usedFallback = NO;
    CGRect bounds = id_resolve_display_bounds(ctrl, targetDisplay, &usedFallback);
    if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) {
        static _Atomic uint32_t gZeroBoundsDiag = 0;
        if (atomic_fetch_add_explicit(&gZeroBoundsDiag, 1, memory_order_relaxed) < 8) {
            id_diag_log(
                "inject_mouse_zero_bounds",
                @"displayID=%u video=%ux%u raw=(%.1f,%.1f) kind=%d",
                targetDisplay, video_w, video_h, x, y, kind
            );
        }
        return NO;
    }
    double maxX = bounds.size.width;
    double scaleX = 1.0;
    if (video_w > 0) {
        maxX = (double)video_w;
        scaleX = bounds.size.width / (double)video_w;
    }
    double maxY = bounds.size.height;
    double scaleY = 1.0;
    if (video_h > 0) {
        maxY = (double)video_h;
        scaleY = bounds.size.height / (double)video_h;
    }
    double localX = fmax(0.0, fmin(maxX, x)) * scaleX;
    double localY = fmax(0.0, fmin(maxY, y)) * scaleY;
    if (localX >= bounds.size.width) localX = bounds.size.width - 1.0;
    if (localY >= bounds.size.height) localY = bounds.size.height - 1.0;
    CGPoint localPt = CGPointMake(localX, localY);
    CGPoint pt = CGPointMake(bounds.origin.x + localX, bounds.origin.y + localY);

    ctrl->_lastInputLocalX = localX;
    ctrl->_lastInputLocalY = localY;
    ctrl->_hasLastInputPoint = YES;

    static _Atomic uint32_t gInjectDiagCount = 0;
    if (atomic_fetch_add_explicit(&gInjectDiagCount, 1, memory_order_relaxed) < 8) {
        id_diag_log(
            "inject_mouse",
            @"displayID=%u fallback=%d bounds=(%.0f,%.0f %.0fx%.0f) video=%ux%u raw=(%.1f,%.1f) local=(%.1f,%.1f) global=(%.1f,%.1f) kind=%d sidecar=%d",
            targetDisplay, usedFallback ? 1 : 0, bounds.origin.x, bounds.origin.y, bounds.size.width, bounds.size.height,
            video_w, video_h, x, y, localX, localY, pt.x, pt.y, kind, sidecar_touch
        );
    }

    outTarget->targetDisplay = targetDisplay;
    outTarget->usedFallback = usedFallback;
    outTarget->bounds = bounds;
    outTarget->localPt = localPt;
    outTarget->globalPt = pt;
    return YES;
}

static void id_inject_mouse_hover(const IDMouseTarget *t) {
    id_sidecar_clear_for_non_sidecar_input(t->targetDisplay, t->bounds, t->globalPt, YES);
    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    id_warp_cursor_to_display(t->targetDisplay, t->localPt, t->globalPt, t->usedFallback);
    id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventMouseMoved, t->globalPt, kCGMouseButtonLeft, 0);
    id_sidecar_arm_warp_suppress_at(80, t->globalPt);
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
}

static BOOL id_should_suppress_mouse_tail(IDCaptureController *ctrl, int32_t kind) {
    if (kind == 1 && atomic_load_explicit(&ctrl->_suppressRightClickTail, memory_order_acquire)) {
        return YES;
    }
    if ((kind == 2 || kind == 3) &&
        atomic_exchange_explicit(&ctrl->_suppressRightClickTail, NO, memory_order_acq_rel)) {
        return YES;
    }
    return NO;
}

static void id_inject_mouse_right_click(
    IDCaptureController *ctrl,
    const IDMouseTarget *t,
    BOOL useSidecar,
    BOOL fallbackRestore,
    CGPoint fallbackOrigin,
    uint64_t touchGen
) {
    // Right-click fires down+up immediately on Began (`kind == 4`). Suppress both micro-drags
    // (`kind == 1`) and the trailing release (`kind == 2`) until the finger lifts so the context
    // menu is never disturbed or dismissed.
    atomic_store_explicit(&ctrl->_suppressRightClickTail, YES, memory_order_release);
    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    id_warp_cursor_to_display(t->targetDisplay, t->localPt, t->globalPt, t->usedFallback);
    id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventMouseMoved, t->globalPt, kCGMouseButtonLeft, 0);
    if (useSidecar) {
        os_unfair_lock_lock(&gSidecarLock);
        id_sidecar_hide_cursor_locked();
        os_unfair_lock_unlock(&gSidecarLock);
    }
    id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventRightMouseDown, t->globalPt, kCGMouseButtonRight, 0);
    id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventRightMouseUp, t->globalPt, kCGMouseButtonRight, 0);
    id_sidecar_arm_warp_suppress_at(40, t->globalPt);
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    id_sidecar_complete_post(useSidecar, fallbackRestore, fallbackOrigin, touchGen, YES, 180);
}

static void id_prepare_cursor_for_mouse_action(const IDMouseTarget *t, int32_t kind, BOOL useSidecar) {
    // Warp cursor onto target display before mouse-down (`kind == 0` / `5`) so WindowServer never
    // clamps clicks onto the primary Mac display. Always post a tagged `kCGEventMouseMoved` before
    // down so AppKit/Chromium/Electron/Qt hit-testing and NSTrackingArea see the pointer on the
    // clicked target, then immediately re-assert cursor hiding under Sidecar touch.
    // For drags (`kind == 1`) and releases (`kind == 2` / `3`), warp position only if the pointer
    // left the target display so Down/Up never tear across displays.
    if (kind == 0 || kind == 5) {
        id_warp_cursor_to_display(t->targetDisplay, t->localPt, t->globalPt, t->usedFallback);
        id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventMouseMoved, t->globalPt, kCGMouseButtonLeft, 0);
        if (useSidecar) {
            os_unfair_lock_lock(&gSidecarLock);
            id_sidecar_hide_cursor_locked();
            os_unfair_lock_unlock(&gSidecarLock);
        }
    } else if (kind == 1 || kind == 2 || kind == 3) {
        CGEventRef curEv = CGEventCreate(NULL);
        if (curEv) {
            CGPoint curLoc = CGEventGetLocation(curEv);
            CFRelease(curEv);
            if (!CGRectContainsPoint(t->bounds, curLoc)) {
                id_warp_cursor_to_display(t->targetDisplay, t->localPt, t->globalPt, t->usedFallback);
            }
        }
    }
}

static void id_mouse_event_params_for_kind(int32_t kind, CGEventType *outType, int64_t *outClickState) {
    // Exact 2-click sequence for double-tap:
    // Tap 1: kind=0 (Down clickState=1) -> kind=2 (Up clickState=1)
    // Tap 2: kind=5 (Down clickState=2) -> kind=3 (Up clickState=2)
    switch (kind) {
        case 0: *outType = kCGEventLeftMouseDown; *outClickState = 1; break;
        case 1: *outType = kCGEventLeftMouseDragged; *outClickState = 0; break;
        case 2: *outType = kCGEventLeftMouseUp; *outClickState = 1; break;
        case 3: *outType = kCGEventLeftMouseUp; *outClickState = 2; break;
        case 5: *outType = kCGEventLeftMouseDown; *outClickState = 2; break;
        default: *outType = kCGEventLeftMouseDown; *outClickState = 0; break;
    }
}

void id_macos_inject_mouse(
    void *handle,
    uint32_t video_w,
    uint32_t video_h,
    int32_t kind,
    double x,
    double y,
    int32_t sidecar_touch
) {
    if (!handle || !isfinite(x) || !isfinite(y)) {
        return;
    }
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    IDMouseTarget target;
    if (!id_resolve_mouse_target(ctrl, video_w, video_h, kind, x, y, sidecar_touch, &target)) {
        return;
    }

    // Hover pointer move (`kind == 6`, used by Web remote control).
    if (kind == 6) {
        id_inject_mouse_hover(&target);
        return;
    }
    if (id_should_suppress_mouse_tail(ctrl, kind)) {
        return;
    }

    BOOL useSidecar = (sidecar_touch != 0);
    BOOL fallbackRestore = NO;
    CGPoint fallbackOrigin = CGPointZero;
    BOOL touchButtonDown = (kind == 0 || kind == 1 || kind == 5);
    uint64_t touchGen = 0;
    if (useSidecar) {
        touchGen = id_sidecar_begin_touch_if_needed(target.bounds, touchButtonDown, &fallbackRestore, &fallbackOrigin);
    } else {
        id_sidecar_clear_for_non_sidecar_input(target.targetDisplay, target.bounds, target.globalPt, YES);
    }

    if (kind == 4) {
        id_inject_mouse_right_click(ctrl, &target, useSidecar, fallbackRestore, fallbackOrigin, touchGen);
        return;
    }
    if (kind == 0 || kind == 5) {
        atomic_store_explicit(&ctrl->_suppressRightClickTail, NO, memory_order_release);
    }

    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    id_prepare_cursor_for_mouse_action(&target, kind, useSidecar);

    CGEventType evType = kCGEventLeftMouseDown;
    int64_t clickState = 0;
    id_mouse_event_params_for_kind(kind, &evType, &clickState);
    id_post_tagged_mouse_event(kCGSessionEventTap, evType, target.globalPt, kCGMouseButtonLeft, clickState);

    id_sidecar_arm_warp_suppress_at(40, target.globalPt);
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    BOOL isRelease = (kind == 2 || kind == 3);
    id_sidecar_complete_post(useSidecar, fallbackRestore, fallbackOrigin, touchGen, isRelease, 180);
}

void id_macos_inject_scroll(void *handle, double dx, double dy, int32_t sidecar_touch) {
    if (!handle || !isfinite(dx) || !isfinite(dy)) {
        return;
    }
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
    BOOL usedFallback = NO;
    CGRect bounds = id_resolve_display_bounds(ctrl, targetDisplay, &usedFallback);

    BOOL useSidecar = (sidecar_touch != 0);
    BOOL fallbackRestore = NO;
    CGPoint fallbackOrigin = CGPointZero;
    uint64_t touchGen = 0;
    if (useSidecar) {
        touchGen = id_sidecar_begin_touch_if_needed(bounds, NO, &fallbackRestore, &fallbackOrigin);
    } else {
        id_sidecar_clear_for_non_sidecar_input(targetDisplay, bounds, CGPointZero, NO);
    }

    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    if (bounds.size.width > 0.0 && bounds.size.height > 0.0) {
        CGEventRef curEv = CGEventCreate(NULL);
        BOOL inside = NO;
        if (curEv) {
            inside = CGRectContainsPoint(bounds, CGEventGetLocation(curEv));
            CFRelease(curEv);
        }
        if (!inside) {
            double lx = ctrl->_hasLastInputPoint
                ? MIN(ctrl->_lastInputLocalX, bounds.size.width - 1.0)
                : (bounds.size.width * 0.5);
            double ly = ctrl->_hasLastInputPoint
                ? MIN(ctrl->_lastInputLocalY, bounds.size.height - 1.0)
                : (bounds.size.height * 0.5);
            CGPoint pt = CGPointMake(bounds.origin.x + lx, bounds.origin.y + ly);
            id_warp_cursor_to_display(targetDisplay, CGPointMake(lx, ly), pt, usedFallback);
            if (!useSidecar) {
                id_post_tagged_mouse_event(kCGSessionEventTap, kCGEventMouseMoved, pt, kCGMouseButtonLeft, 0);
            }
        }
    }
    ctrl->_scrollRemX += dx;
    ctrl->_scrollRemY += dy;
    int32_t ix = (int32_t)llround(ctrl->_scrollRemX);
    int32_t iy = (int32_t)llround(ctrl->_scrollRemY);
    if (ix == 0 && iy == 0) {
        atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
        id_sidecar_complete_post(useSidecar, fallbackRestore, fallbackOrigin, touchGen, YES, 120);
        return;
    }
    ctrl->_scrollRemX -= (double)ix;
    ctrl->_scrollRemY -= (double)iy;
    CGEventRef ev = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitPixel, 2, iy, ix);
    if (ev) {
        id_tag_injected_event(ev);
        CGEventPost(kCGSessionEventTap, ev);
        CFRelease(ev);
    }
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    id_sidecar_complete_post(useSidecar, fallbackRestore, fallbackOrigin, touchGen, YES, 120);
}

static CGEventFlags id_mods_to_cg_flags(uint8_t mods) {
    CGEventFlags f = 0;
    if (mods & (1u << 0)) f |= kCGEventFlagMaskShift;
    if (mods & (1u << 1)) f |= kCGEventFlagMaskControl;
    if (mods & (1u << 2)) f |= kCGEventFlagMaskAlternate;
    if (mods & (1u << 3)) f |= kCGEventFlagMaskCommand;
    return f;
}

typedef struct {
    uint8_t keycode;
    uint8_t valid;
} IDAnsiKeyMapEntry;

static const IDAnsiKeyMapEntry kIDAsciiToAnsiKeyMap[128] = {
    ['a'] = { 0x00, 1 }, ['s'] = { 0x01, 1 }, ['d'] = { 0x02, 1 }, ['f'] = { 0x03, 1 },
    ['h'] = { 0x04, 1 }, ['g'] = { 0x05, 1 }, ['z'] = { 0x06, 1 }, ['x'] = { 0x07, 1 },
    ['c'] = { 0x08, 1 }, ['v'] = { 0x09, 1 }, ['b'] = { 0x0B, 1 }, ['q'] = { 0x0C, 1 },
    ['w'] = { 0x0D, 1 }, ['e'] = { 0x0E, 1 }, ['r'] = { 0x0F, 1 }, ['y'] = { 0x10, 1 },
    ['t'] = { 0x11, 1 }, ['1'] = { 0x12, 1 }, ['2'] = { 0x13, 1 }, ['3'] = { 0x14, 1 },
    ['4'] = { 0x15, 1 }, ['6'] = { 0x16, 1 }, ['5'] = { 0x17, 1 }, ['='] = { 0x18, 1 },
    ['9'] = { 0x19, 1 }, ['7'] = { 0x1A, 1 }, ['-'] = { 0x1B, 1 }, ['8'] = { 0x1C, 1 },
    ['0'] = { 0x1D, 1 }, [']'] = { 0x1E, 1 }, ['o'] = { 0x1F, 1 }, ['u'] = { 0x20, 1 },
    ['['] = { 0x21, 1 }, ['i'] = { 0x22, 1 }, ['p'] = { 0x23, 1 }, ['l'] = { 0x25, 1 },
    ['j'] = { 0x26, 1 }, ['\''] = { 0x27, 1 }, ['k'] = { 0x28, 1 }, [';'] = { 0x29, 1 },
    ['\\'] = { 0x2A, 1 }, [','] = { 0x2B, 1 }, ['/'] = { 0x2C, 1 }, ['n'] = { 0x2D, 1 },
    ['m'] = { 0x2E, 1 }, ['.'] = { 0x2F, 1 }, [' '] = { 0x31, 1 }, ['`'] = { 0x32, 1 },
};

static int32_t id_ascii_to_ansi_keycode(uint16_t ch) {
    if (ch >= 'A' && ch <= 'Z') {
        ch = (uint16_t)(ch - 'A' + 'a');
    }
    if (ch >= 128 || !kIDAsciiToAnsiKeyMap[ch].valid) {
        return -1;
    }
    return (int32_t)kIDAsciiToAnsiKeyMap[ch].keycode;
}

static CGEventFlags id_extra_flags_for_keycode(uint16_t key_code) {
    // 1 = SecondaryFn, 2 = NumericPad | SecondaryFn
    static const uint8_t kFlagKind[128] = {
        [0x7B] = 2, [0x7C] = 2, [0x7D] = 2, [0x7E] = 2, // Left/Right/Down/Up Arrow
        [0x73] = 1, [0x74] = 1, [0x75] = 1, [0x77] = 1, [0x79] = 1, // Home/PageUp/ForwardDelete/End/PageDown
        [0x7A] = 1, [0x78] = 1, [0x63] = 1, [0x76] = 1, // F1-F4
        [0x60] = 1, [0x61] = 1, [0x62] = 1, [0x64] = 1, // F5-F8
        [0x65] = 1, [0x6D] = 1, [0x67] = 1, [0x6F] = 1, // F9-F12
    };
    if (key_code >= 128) {
        return 0;
    }
    uint8_t kind = kFlagKind[key_code];
    if (kind == 2) {
        return kCGEventFlagMaskNumericPad | kCGEventFlagMaskSecondaryFn;
    }
    if (kind == 1) {
        return kCGEventFlagMaskSecondaryFn;
    }
    return 0;
}

void id_macos_inject_key_code_mods(uint16_t key_code, uint8_t mods) {
    CGEventFlags modFlags = id_mods_to_cg_flags(mods);
    CGEventFlags keyFlags = modFlags | id_extra_flags_for_keycode(key_code);
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
    // Global macOS Symbolic Hotkeys (Spaces Ctrl+Left/Right, Mission Control Ctrl+Up, Cmd+Tab)
    // are intercepted at kCGHIDEventTap and require SecondaryFn/NumericPad flags on arrow keys
    // plus explicit kCGEventFlagsChanged modifier press/release transitions.
    CGEventTapLocation tap = (mods != 0) ? kCGHIDEventTap : kCGSessionEventTap;

    CGKeyCode modKeys[4];
    CGEventFlags modKeyFlags[4];
    int modCount = 0;
    if (mods & (1u << 1)) { modKeys[modCount] = 0x3B; modKeyFlags[modCount] = kCGEventFlagMaskControl; modCount++; }
    if (mods & (1u << 2)) { modKeys[modCount] = 0x3A; modKeyFlags[modCount] = kCGEventFlagMaskAlternate; modCount++; }
    if (mods & (1u << 0)) { modKeys[modCount] = 0x38; modKeyFlags[modCount] = kCGEventFlagMaskShift; modCount++; }
    if (mods & (1u << 3)) { modKeys[modCount] = 0x37; modKeyFlags[modCount] = kCGEventFlagMaskCommand; modCount++; }

    CGEventFlags heldFlags = 0;
    for (int i = 0; i < modCount; i++) {
        heldFlags |= modKeyFlags[i];
        CGEventRef mDown = CGEventCreateKeyboardEvent(src, modKeys[i], true);
        if (mDown) {
            CGEventSetType(mDown, kCGEventFlagsChanged);
            CGEventSetFlags(mDown, heldFlags);
            CGEventPost(tap, mDown);
            CFRelease(mDown);
        }
    }
    if (modCount > 0) {
        usleep(4000);
    }

    CGEventRef down = CGEventCreateKeyboardEvent(src, (CGKeyCode)key_code, true);
    CGEventRef up = CGEventCreateKeyboardEvent(src, (CGKeyCode)key_code, false);
    if (down) {
        if (keyFlags != 0) CGEventSetFlags(down, keyFlags);
        CGEventPost(tap, down);
        CFRelease(down);
    }
    if (modCount > 0) {
        usleep(12000);
    }
    if (up) {
        if (keyFlags != 0) CGEventSetFlags(up, keyFlags);
        CGEventPost(tap, up);
        CFRelease(up);
    }

    if (modCount > 0) {
        usleep(4000);
        for (int i = modCount - 1; i >= 0; i--) {
            heldFlags &= ~modKeyFlags[i];
            CGEventRef mUp = CGEventCreateKeyboardEvent(src, modKeys[i], false);
            if (mUp) {
                CGEventSetType(mUp, kCGEventFlagsChanged);
                CGEventSetFlags(mUp, heldFlags);
                CGEventPost(tap, mUp);
                CFRelease(mUp);
            }
        }
    }
    if (src) CFRelease(src);
}

void id_macos_inject_key_code(uint16_t key_code) {
    id_macos_inject_key_code_mods(key_code, 0);
}

void id_macos_inject_unicode_mods(uint16_t ch, uint8_t mods) {
    if (mods != 0) {
        int32_t kc = id_ascii_to_ansi_keycode(ch);
        if (kc >= 0) {
            id_macos_inject_key_code_mods((uint16_t)kc, mods);
            return;
        }
    }
    UniChar uc = (UniChar)ch;
    CGEventFlags flags = id_mods_to_cg_flags(mods);
    CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0, true);
    CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0, false);
    if (down) {
        if (flags != 0) CGEventSetFlags(down, flags);
        CGEventKeyboardSetUnicodeString(down, 1, &uc);
        CGEventPost(kCGSessionEventTap, down);
        CFRelease(down);
    }
    if (up) {
        if (flags != 0) CGEventSetFlags(up, flags);
        CGEventKeyboardSetUnicodeString(up, 1, &uc);
        CGEventPost(kCGSessionEventTap, up);
        CFRelease(up);
    }
}

void id_macos_inject_unicode(uint16_t ch) {
    id_macos_inject_unicode_mods(ch, 0);
}

void id_macos_inject_text(const uint16_t *units, size_t len) {
    if (!units || len == 0) return;
    if (len > 64) len = 64;
    // CoreGraphics caps a single CGEvent's inline Unicode string at 20 UniChars.
    // Chunk safely without ever splitting a UTF-16 surrogate pair across events.
    size_t offset = 0;
    while (offset < len) {
        size_t chunk = len - offset;
        if (chunk > 20) {
            chunk = 20;
            uint16_t last = units[offset + chunk - 1];
            if (last >= 0xD800 && last <= 0xDBFF && chunk > 1) {
                chunk -= 1;
            }
        }
        CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0, true);
        CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0, false);
        if (down) {
            CGEventKeyboardSetUnicodeString(down, (UniCharCount)chunk, (const UniChar *)(units + offset));
            CGEventPost(kCGSessionEventTap, down);
            CFRelease(down);
        }
        if (up) {
            CGEventKeyboardSetUnicodeString(up, (UniCharCount)chunk, (const UniChar *)(units + offset));
            CGEventPost(kCGSessionEventTap, up);
            CFRelease(up);
        }
        offset += chunk;
    }
}

static void id_write_cursor_out(
    uint32_t *out_x,
    uint32_t *out_y,
    int32_t *out_visible,
    uint32_t x,
    uint32_t y,
    int32_t visible
) {
    if (out_visible) *out_visible = visible;
    if (out_x) *out_x = x;
    if (out_y) *out_y = y;
}

int32_t id_macos_query_cursor(void *handle, uint32_t video_w, uint32_t video_h, uint32_t *out_x, uint32_t *out_y, int32_t *out_visible) {
    if (!handle) return 0;
    if (atomic_load_explicit(&gSidecarActive, memory_order_acquire) &&
        atomic_load_explicit(&gSidecarCursorHidden, memory_order_acquire)) {
        id_write_cursor_out(out_x, out_y, out_visible, 0, 0, 0);
        return 1;
    }
    CGEventRef ev = CGEventCreate(NULL);
    if (!ev) return 0;
    CGPoint loc = CGEventGetLocation(ev);
    CFRelease(ev);

    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
    CGRect bounds = id_resolve_display_bounds(ctrl, targetDisplay, NULL);
    BOOL inside = (bounds.size.width > 0.0 && bounds.size.height > 0.0) && CGRectContainsPoint(bounds, loc);
    if (!inside) {
        id_write_cursor_out(out_x, out_y, out_visible, 0, 0, 0);
        return 1;
    }
    double scaleX = (video_w > 0) ? ((double)video_w / bounds.size.width) : 1.0;
    double scaleY = (video_h > 0) ? ((double)video_h / bounds.size.height) : 1.0;
    uint64_t packedHot = atomic_load_explicit(&ctrl->_cursorHotPacked, memory_order_acquire);
    double hotX = (double)(int32_t)(packedHot >> 32);
    double hotY = (double)(int32_t)(packedHot & 0xFFFFFFFFu);
    // Compensate for cursor hotspot (stored in rendered video-pixel PNG coordinates so the
    // scaled PNG's hotspot aligns 1:1 with the logical pointer position in video pixel space).
    double vx = (loc.x - bounds.origin.x) * scaleX - hotX;
    double vy = (loc.y - bounds.origin.y) * scaleY - hotY;
    id_write_cursor_out(out_x, out_y, out_visible, (uint32_t)MAX(0.0, vx), (uint32_t)MAX(0.0, vy), 1);
    return 1;
}

static int32_t id_png_from_cgimage(CGImageRef cgImg, uint8_t **out_ptr, size_t *out_len) {
    if (!cgImg || !out_ptr || !out_len) return 0;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:cgImg];
    if (!rep) return 0;
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    if (!png || png.length == 0) return 0;
    uint8_t *buf = (uint8_t *)malloc(png.length);
    if (!buf) return 0;
    memcpy(buf, png.bytes, png.length);
    *out_ptr = buf;
    *out_len = png.length;
    return 1;
}

typedef struct {
    double origW;
    double origH;
    size_t w;
    size_t h;
    int32_t hotX;
    int32_t hotY;
} IDCursorRenderMetrics;

static NSCursor *id_resolve_active_cursor(void) {
    NSCursor *cursor = [NSCursor currentSystemCursor];
    if (cursor && cursor.image) {
        return cursor;
    }
    cursor = [NSCursor arrowCursor];
    return (cursor && cursor.image) ? cursor : nil;
}

static void id_cursor_resolve_video_scale(
    IDCaptureController *ctrl,
    uint32_t video_w,
    uint32_t video_h,
    double *outScaleX,
    double *outScaleY,
    CGRect *outBounds
) {
    // Scale the cursor PNG from logical points into the active video pixel coordinate space
    // (`video_w / bounds.size.width`), because legacy clients draw `ChangeCursorImage` PNGs
    // 1:1 in video pixel space.
    // Without this scaling, 2x HiDPI (2048x1536) renders a 1x cursor at 50% size and ABR
    // resolution tier changes make the cursor shrink and grow erratically.
    double scaleX = 1.0;
    double scaleY = 1.0;
    CGRect bounds = CGRectZero;
    if (ctrl) {
        uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
        CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
        bounds = id_resolve_display_bounds(ctrl, targetDisplay, NULL);
        if (video_w > 0 && bounds.size.width > 0.0) {
            scaleX = (double)video_w / bounds.size.width;
        }
        if (video_h > 0 && bounds.size.height > 0.0) {
            scaleY = (double)video_h / bounds.size.height;
        }
        if (scaleX < 0.25 || scaleX > 4.0) scaleX = 1.0;
        if (scaleY < 0.25 || scaleY > 4.0) scaleY = 1.0;
    }
    *outScaleX = scaleX;
    *outScaleY = scaleY;
    *outBounds = bounds;
}

static IDCursorRenderMetrics id_cursor_compute_metrics(
    IDCaptureController *ctrl,
    NSCursor *cursor,
    NSImage *img,
    uint32_t video_w,
    uint32_t video_h
) {
    double scaleX = 1.0;
    double scaleY = 1.0;
    CGRect bounds = CGRectZero;
    id_cursor_resolve_video_scale(ctrl, video_w, video_h, &scaleX, &scaleY, &bounds);

    // Preserve exact logical aspect ratio (including macOS Accessibility enlarged cursors up
    // to 96pt) and render into video-scaled pixel coordinates using thread-safe CoreGraphics.
    NSSize ptSize = img.size;
    double origW = ptSize.width > 0 ? ptSize.width : 24.0;
    double origH = ptSize.height > 0 ? ptSize.height : 24.0;
    double logicalCap = 1.0;
    if (origW > 96.0 || origH > 96.0) {
        logicalCap = 96.0 / MAX(origW, origH);
    }
    double targetW = origW * logicalCap * scaleX;
    double targetH = origH * logicalCap * scaleY;
    double pixelCap = 1.0;
    if (targetW > 192.0 || targetH > 192.0) {
        pixelCap = 192.0 / MAX(targetW, targetH);
    }
    double effScaleX = logicalCap * scaleX * pixelCap;
    double effScaleY = logicalCap * scaleY * pixelCap;
    size_t w = (size_t)MAX(4, llround(origW * effScaleX));
    size_t h = (size_t)MAX(4, llround(origH * effScaleY));

    NSPoint hot = cursor.hotSpot;
    int32_t hotX = (int32_t)llround(hot.x * effScaleX);
    int32_t hotY = (int32_t)llround(hot.y * effScaleY);
    if (ctrl) {
        uint64_t packed = ((uint64_t)(uint32_t)hotX << 32) | (uint32_t)hotY;
        atomic_store_explicit(&ctrl->_cursorHotPacked, packed, memory_order_release);
        uint64_t diagKey = ((uint64_t)(w & 0xFFFF) << 48)
                         | ((uint64_t)(h & 0xFFFF) << 32)
                         | ((uint64_t)(video_w & 0xFFFF) << 16)
                         | (uint64_t)(video_h & 0xFFFF);
        uint64_t prevKey = atomic_exchange_explicit(&ctrl->_lastCursorDiagKey, diagKey, memory_order_relaxed);
        if (prevKey != diagKey) {
            id_diag_log("cursor_png_scale", @"pt=%.0fx%.0f bounds=%.0fx%.0f video=%ux%u scale=%.2fx%.2f png=%zux%zu hot=%.1f,%.1f",
                        origW, origH, bounds.size.width, bounds.size.height, video_w, video_h, scaleX, scaleY, w, h,
                        hot.x * effScaleX, hot.y * effScaleY);
        }
    }

    IDCursorRenderMetrics metrics = { origW, origH, w, h, hotX, hotY };
    return metrics;
}

static BOOL id_cursor_draw_source_to_context(
    CGContextRef cgCtx,
    NSCursor *cursor,
    NSImage *img,
    size_t w,
    size_t h
) {
    NSRect proposed = NSMakeRect(0, 0, (CGFloat)w, (CGFloat)h);
    CGImageRef srcImg = [img CGImageForProposedRect:&proposed context:nil hints:nil];
    if (!srcImg) {
        srcImg = [img CGImageForProposedRect:NULL context:nil hints:nil];
    }
    NSBitmapImageRep *tiffRep = nil;
    if (!srcImg) {
        NSData *tiff = [img TIFFRepresentation];
        if (tiff.length > 0) {
            tiffRep = [NSBitmapImageRep imageRepWithData:tiff];
            srcImg = tiffRep.CGImage;
        }
    }
    if (!srcImg && cursor != [NSCursor arrowCursor]) {
        NSCursor *fallback = [NSCursor arrowCursor];
        NSImage *fbImg = fallback ? fallback.image : nil;
        if (fbImg) {
            srcImg = [fbImg CGImageForProposedRect:&proposed context:nil hints:nil]
                ?: [fbImg CGImageForProposedRect:NULL context:nil hints:nil];
        }
    }
    if (!srcImg) {
        return NO;
    }
    CGContextSetInterpolationQuality(cgCtx, kCGInterpolationHigh);
    CGContextClearRect(cgCtx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h));
    CGContextDrawImage(cgCtx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h), srcImg);
    return YES;
}

static uint64_t id_cursor_hash_bitmap_context(
    CGContextRef cgCtx,
    size_t w,
    size_t h,
    int32_t hotX,
    int32_t hotY
) {
    // Compute FNV-1a hash of (w, h, hotX, hotY, raw RGBA pixels) BEFORE expensive PNG zlib
    // compression so unchanged cursors skip PNG encoding ~99% of ticks.
    uint64_t hv = 14695981039346656037ULL;
    uint32_t meta[4] = { (uint32_t)w, (uint32_t)h, (uint32_t)hotX, (uint32_t)hotY };
    for (size_t m = 0; m < 4; m++) {
        uint32_t v = meta[m];
        for (int b = 0; b < 4; b++) {
            hv ^= (uint64_t)((v >> (b * 8)) & 0xFFu);
            hv *= 1099511628211ULL;
        }
    }
    const uint8_t *px = (const uint8_t *)CGBitmapContextGetData(cgCtx);
    if (px) {
        size_t stride = CGBitmapContextGetBytesPerRow(cgCtx);
        size_t rowBytes = w * 4;
        for (size_t y = 0; y < h; y++) {
            const uint8_t *row = px + y * stride;
            for (size_t x = 0; x < rowBytes; x++) {
                hv ^= (uint64_t)row[x];
                hv *= 1099511628211ULL;
            }
        }
    }
    if (hv == 0) hv = 1;
    return hv;
}

int32_t id_macos_cursor_png_if_changed(
    void *handle,
    uint32_t video_w,
    uint32_t video_h,
    uint64_t *in_out_hash,
    uint8_t **out_ptr,
    size_t *out_len
) {
    @autoreleasepool {
        if (!out_ptr || !out_len) return 0;
        *out_ptr = NULL;
        *out_len = 0;

        NSCursor *cursor = id_resolve_active_cursor();
        NSImage *img = cursor ? cursor.image : nil;
        if (!img) {
            id_diag_log("cursor_png_err", @"stage=no_image");
            return 0;
        }

        IDCaptureController *ctrl = handle ? (__bridge IDCaptureController *)handle : nil;
        IDCursorRenderMetrics m = id_cursor_compute_metrics(ctrl, cursor, img, video_w, video_h);

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        if (!cs) return 0;
        CGContextRef cgCtx = CGBitmapContextCreate(
            NULL,
            m.w,
            m.h,
            8,
            m.w * 4,
            cs,
            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big
        );
        CGColorSpaceRelease(cs);
        if (!cgCtx) return 0;

        if (!id_cursor_draw_source_to_context(cgCtx, cursor, img, m.w, m.h)) {
            CGContextRelease(cgCtx);
            id_diag_log("cursor_png_err", @"stage=no_cgimage pt=%.0fx%.0f target=%zux%zu", m.origW, m.origH, m.w, m.h);
            return 0;
        }

        uint64_t computed_hash = 0;
        if (in_out_hash) {
            uint64_t hv = id_cursor_hash_bitmap_context(cgCtx, m.w, m.h, m.hotX, m.hotY);
            if (*in_out_hash == hv) {
                CGContextRelease(cgCtx);
                return 2;
            }
            computed_hash = hv;
        }

        CGImageRef scaledImg = CGBitmapContextCreateImage(cgCtx);
        CGContextRelease(cgCtx);
        if (!scaledImg) return 0;

        int32_t ok = id_png_from_cgimage(scaledImg, out_ptr, out_len);
        CGImageRelease(scaledImg);
        if (ok == 0) return 0;
        if (in_out_hash && computed_hash != 0) {
            *in_out_hash = computed_hash;
        }
        return 1;
    }
}

int32_t id_macos_cursor_png(void *handle, uint32_t video_w, uint32_t video_h, uint8_t **out_ptr, size_t *out_len) {
    return id_macos_cursor_png_if_changed(handle, video_w, video_h, NULL, out_ptr, out_len) == 1 ? 1 : 0;
}

int32_t id_macos_capture_screenshot_png(void *handle, uint8_t **out_ptr, size_t *out_len) {
    @autoreleasepool {
        if (!handle || !out_ptr || !out_len) return 0;
        *out_ptr = NULL;
        *out_len = 0;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        if (!ctrl.queue) return 0;
        CGImageRef cgImg = NULL;
        OSStatus st = noErr;
        {
            __block id pbObj = nil;
            dispatch_sync(ctrl.queue, ^{
                if (!atomic_load_explicit(&ctrl->_stopped, memory_order_acquire) && ctrl.lastPixelBuffer) {
                    pbObj = ctrl.lastPixelBuffer;
                }
            });
            if (!pbObj) return 0;
            st = VTCreateCGImageFromCVPixelBuffer((__bridge CVPixelBufferRef)pbObj, NULL, &cgImg);
        }
        if (st != noErr || !cgImg) {
            if (cgImg) CGImageRelease(cgImg);
            return 0;
        }
        int32_t ok = id_png_from_cgimage(cgImg, out_ptr, out_len);
        CGImageRelease(cgImg);
        return ok;
    }
}

static void id_resolve_display_pixel_size(
    CGDirectDisplayID targetID,
    size_t fallbackW,
    size_t fallbackH,
    size_t *outW,
    size_t *outH
) {
    size_t pixW = fallbackW;
    size_t pixH = fallbackH;
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(targetID);
    if (mode) {
        size_t mw = CGDisplayModeGetPixelWidth(mode);
        size_t mh = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
        if (mw >= 64 && mh >= 64) {
            pixW = mw;
            pixH = mh;
        }
    }
    *outW = MAX((size_t)64, pixW);
    *outH = MAX((size_t)64, pixH);
}

static int32_t id_capture_display_sck_png(CGDirectDisplayID targetID, uint8_t **out_ptr, size_t *out_len) {
    // Prefer macOS 14+ in-process ScreenCaptureKit SCScreenshotManager (works cleanly on
    // physical & CGVirtualDisplay screens, including negative coordinates, with zero CLI quirks).
    if (@available(macOS 14.0, *)) {
        Class ssCls = NSClassFromString(@"SCScreenshotManager");
        if (ssCls == Nil || ![ssCls respondsToSelector:@selector(captureImageWithFilter:configuration:completionHandler:)]) {
            return 0;
        }
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block SCDisplay *matchedDisplay = nil;
        [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                   onScreenWindowsOnly:NO
                                                     completionHandler:^(SCShareableContent * _Nullable content, NSError * _Nullable error) {
            if (!error && content) {
                for (SCDisplay *d in content.displays) {
                    if (d.displayID == targetID) {
                        matchedDisplay = d;
                        break;
                    }
                }
            }
            dispatch_semaphore_signal(sem);
        }];
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC))) != 0 || !matchedDisplay) {
            return 0;
        }
        SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:matchedDisplay excludingWindows:@[]];
        SCStreamConfiguration *cfg = [SCStreamConfiguration new];
        size_t pixW = 0;
        size_t pixH = 0;
        id_resolve_display_pixel_size(targetID, (size_t)matchedDisplay.width, (size_t)matchedDisplay.height, &pixW, &pixH);
        cfg.width = pixW;
        cfg.height = pixH;
        cfg.showsCursor = YES;
        dispatch_semaphore_t capSem = dispatch_semaphore_create(0);
        __block CGImageRef capturedImg = NULL;
        __block _Atomic BOOL capTimedOut = NO;
        [(Class<IDSCScreenshotManagerProto>)ssCls captureImageWithFilter:filter
                                                           configuration:cfg
                                                       completionHandler:^(CGImageRef _Nullable img, NSError * _Nullable err) {
            (void)err;
            if (img && !atomic_load_explicit(&capTimedOut, memory_order_acquire)) {
                capturedImg = CGImageRetain(img);
            }
            dispatch_semaphore_signal(capSem);
        }];
        long waitRc = dispatch_semaphore_wait(capSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)));
        if (waitRc != 0) {
            atomic_store_explicit(&capTimedOut, YES, memory_order_release);
            if (capturedImg) {
                CGImageRelease(capturedImg);
            }
            return 0;
        }
        if (!capturedImg) {
            return 0;
        }
        int32_t ok = id_png_from_cgimage(capturedImg, out_ptr, out_len);
        CGImageRelease(capturedImg);
        return ok;
    }
    return 0;
}

int32_t id_macos_display_screenshot_png(uint32_t display_id, uint8_t **out_ptr, size_t *out_len) {
    @autoreleasepool {
        if (!out_ptr || !out_len) return 0;
        *out_ptr = NULL;
        *out_len = 0;
        CGDirectDisplayID targetID = display_id != 0 ? (CGDirectDisplayID)display_id : CGMainDisplayID();
        // 1) Prefer macOS 14+ in-process ScreenCaptureKit SCScreenshotManager.
        if (id_capture_display_sck_png(targetID, out_ptr, out_len) != 0) {
            return 1;
        }
        // 2) Fallback: CoreGraphics CGDisplayCreateImage via dlsym (avoids macOS 15 SDK deprecation error).
        IDCGDisplayCreateImageFn cgCreateImage = (IDCGDisplayCreateImageFn)dlsym(RTLD_DEFAULT, "CGDisplayCreateImage");
        if (cgCreateImage) {
            CGImageRef cgImg = cgCreateImage(targetID);
            if (cgImg) {
                int32_t ok = id_png_from_cgimage(cgImg, out_ptr, out_len);
                CGImageRelease(cgImg);
                if (ok != 0) return 1;
            }
        }
        return 0;
    }
}

void id_macos_free_bytes(uint8_t *ptr) {
    if (ptr) free(ptr);
}

