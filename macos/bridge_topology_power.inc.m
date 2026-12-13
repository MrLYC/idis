// ============================================================================
// Standalone Ephemeral Virtual Displays (macOS)
// ============================================================================

uint32_t id_macos_main_display_id(void) {
    return (uint32_t)CGMainDisplayID();
}

uint32_t id_macos_list_online_displays(uint32_t *out_ids, uint32_t max_count) {
    if (!out_ids || max_count == 0) return 0;
    uint32_t cap = max_count > 32 ? 32 : max_count;
    CGDirectDisplayID displays[32];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(cap, displays, &count) != kCGErrorSuccess) {
        return 0;
    }
    if (count > cap) count = cap;
    uint32_t written = 0;
    for (uint32_t i = 0; i < count; i++) {
        CGDirectDisplayID did = displays[i];
        if (CGDisplayIsAsleep(did)) continue;
        if (CGDisplayMirrorsDisplay(did) != kCGNullDirectDisplay) continue;
        // Skip idis's own virtual displays (vendor 0x1E6D, product 0x5B11/0x5B12)
        // so physical external monitors keep stable numbering.
        uint32_t vendor = CGDisplayVendorNumber(did);
        uint32_t model = CGDisplayModelNumber(did);
        if (vendor == 0x1E6Du && (model == 0x5B11u || model == 0x5B12u)) continue;
        out_ids[written++] = (uint32_t)did;
    }
    return written;
}

int32_t id_macos_display_bounds(
    uint32_t display_id,
    int32_t *out_x,
    int32_t *out_y,
    uint32_t *out_w,
    uint32_t *out_h
) {
    if (display_id == kCGNullDirectDisplay) return 0;
    CGRect b = CGDisplayBounds((CGDirectDisplayID)display_id);
    if (b.size.width < 1.0 || b.size.height < 1.0) return 0;
    if (out_x) *out_x = (int32_t)llround(b.origin.x);
    if (out_y) *out_y = (int32_t)llround(b.origin.y);
    if (out_w) *out_w = (uint32_t)llround(b.size.width);
    if (out_h) *out_h = (uint32_t)llround(b.size.height);
    return 1;
}

void *id_macos_virtual_display_create(
    const char *name,
    uint32_t width,
    uint32_t height,
    uint32_t serial_num
) {
    @autoreleasepool {
        uint32_t w = (width >= 320 && width <= 3840) ? (width & ~1u) : 1280;
        uint32_t h = (height >= 240 && height <= 2160) ? (height & ~1u) : 720;
        NSString *nsName = (name && name[0]) ? [NSString stringWithUTF8String:name] : @"idis Virtual";
        id_mark_virtual_display_topology_change();
        // Headless standalone virtual display: distinct productID (0x5B12 vs iPad 0x5B11) so
        // macOS WindowServer does not conflate DisplaySets modes with active iPad virtual displays.
        IDVirtualDisplayWrapper *vd = [[IDVirtualDisplayWrapper alloc]
            initWithWidth:w
                   height:h
                    hiDPI:1
                productID:0x5B12u
                serialNum:(serial_num != 0 ? serial_num : 0x49448001u)
                     name:nsName
       terminationHandler:nil];
        if (!vd || vd.displayID == kCGNullDirectDisplay) {
            id_diag_log("standalone_vd_create_failed", @"name=%@ req=%ux%u", nsName, w, h);
            return NULL;
        }
        // Brief settle window so WindowServer registers bounds before immediate preview/capture.
        CGRect settledBounds = CGRectZero;
        for (int i = 0; i < 6; i++) {
            settledBounds = CGDisplayBounds(vd.displayID);
            if (settledBounds.size.width >= 320.0 && settledBounds.size.height >= 240.0) break;
            usleep(35000);
        }
        // If WindowServer defaulted a small standalone virtual display (e.g. 480x320) to a half-size
        // 2x HiDPI mode (240x160 pt), re-assert the requested 1x logical mode now that the display
        // has settled in WindowServer's active mode table. Avoid redundant helper spawns when the
        // initial mode match succeeded and local CGDisplayBounds cache is merely lagging at 0x0.
        uint32_t settledW = (uint32_t)llround(settledBounds.size.width);
        uint32_t settledH = (uint32_t)llround(settledBounds.size.height);
        if (!vd.lastModeMatchedExact || (settledW > 0 && (settledW != w || settledH != h))) {
            [vd selectMatchingCGDisplayModeLogicalW:w logicalH:h];
        }
        // Re-verify un-mirrored extended topology after WindowServer settles DisplaySets so the
        // virtual display always appears in macOS System Settings -> Displays -> Arrangement.
        if (CGDisplayMirrorsDisplay(vd.displayID) != kCGNullDirectDisplay) {
            CGDisplayConfigRef cfg = NULL;
            if (CGBeginDisplayConfiguration(&cfg) == kCGErrorSuccess && cfg) {
                CGConfigureDisplayMirrorOfDisplay(cfg, vd.displayID, kCGNullDirectDisplay);
                CGCompleteDisplayConfiguration(cfg, kCGConfigureForSession);
            }
        }
        id_register_standalone_virtual_display(vd);
        id_mark_virtual_display_topology_change();
        id_reassert_active_virtual_displays_after_topology_change();
        id_diag_log("standalone_vd_created", @"name=%@ displayID=%u req=%ux%u", nsName, vd.displayID, w, h);
        return (__bridge_retained void *)vd;
    }
}

uint32_t id_macos_virtual_display_id(void *handle) {
    if (!handle) return 0;
    IDVirtualDisplayWrapper *vd = (__bridge IDVirtualDisplayWrapper *)handle;
    return (uint32_t)vd.displayID;
}

void id_macos_virtual_display_destroy(void *handle) {
    @autoreleasepool {
        if (!handle) return;
        id_mark_virtual_display_topology_change();
        IDVirtualDisplayWrapper *vd = (__bridge_transfer IDVirtualDisplayWrapper *)handle;
        id_unregister_standalone_virtual_display(vd);
        id_diag_log("standalone_vd_destroyed", @"displayID=%u", vd.displayID);
        vd.displayObj = nil;
        id_mark_virtual_display_topology_change();
        id_reassert_active_virtual_displays_after_topology_change();
    }
}

// ============================================================================
// Native macOS Power Source Status (IOKit IOPowerSources)
// ============================================================================
// Returns 1 on success, 0 if power-source info is unavailable.
// out_source: 1 = AC Power (plugged in / charging / full), 2 = Battery Power (unplugged), 0 = Unknown.
// out_has_battery: 1 if an internal battery is present, 0 otherwise (e.g. Mac mini / Studio / iMac).
// out_is_charging: 1 if currently charging, 0 otherwise.
// out_percent: 0..100 if known, -1 otherwise.
static void id_power_write_status_outputs(
    int32_t *out_source,
    int32_t *out_has_battery,
    int32_t *out_is_charging,
    int32_t *out_percent,
    int32_t source,
    int32_t hasBattery,
    int32_t isCharging,
    int32_t percent
) {
    if (out_source) *out_source = source;
    if (out_has_battery) *out_has_battery = hasBattery;
    if (out_is_charging) *out_is_charging = isCharging;
    if (out_percent) *out_percent = percent;
}

static int32_t id_power_parse_source_string(CFTypeRef obj, int32_t fallback) {
    if (!obj || CFGetTypeID(obj) != CFStringGetTypeID()) {
        return fallback;
    }
    if (CFStringCompare((CFStringRef)obj, CFSTR(kIOPSACPowerValue), 0) == kCFCompareEqualTo) {
        return 1;
    }
    if (CFStringCompare((CFStringRef)obj, CFSTR(kIOPSBatteryPowerValue), 0) == kCFCompareEqualTo) {
        return 2;
    }
    return fallback;
}

static BOOL id_power_read_capacity_percent(CFDictionaryRef desc, int32_t *outPercent) {
    CFTypeRef curObj = CFDictionaryGetValue(desc, CFSTR(kIOPSCurrentCapacityKey));
    CFTypeRef maxObj = CFDictionaryGetValue(desc, CFSTR(kIOPSMaxCapacityKey));
    if (!curObj || !maxObj ||
        CFGetTypeID(curObj) != CFNumberGetTypeID() ||
        CFGetTypeID(maxObj) != CFNumberGetTypeID()) {
        return NO;
    }
    int32_t curCap = 0;
    int32_t maxCap = 0;
    if (!CFNumberGetValue((CFNumberRef)curObj, kCFNumberSInt32Type, &curCap) ||
        !CFNumberGetValue((CFNumberRef)maxObj, kCFNumberSInt32Type, &maxCap) ||
        maxCap <= 0) {
        return NO;
    }
    int32_t pct = (int32_t)(((int64_t)curCap * 100LL) / (int64_t)maxCap);
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    *outPercent = pct;
    return YES;
}

static void id_power_merge_source_description(
    CFDictionaryRef desc,
    int32_t *ioSource,
    int32_t *ioHasBattery,
    int32_t *ioIsCharging,
    int32_t *ioPercent
) {
    CFTypeRef psType = CFDictionaryGetValue(desc, CFSTR(kIOPSTypeKey));
    if (psType && CFGetTypeID(psType) == CFStringGetTypeID() &&
        CFStringCompare((CFStringRef)psType, CFSTR(kIOPSInternalBatteryType), 0) == kCFCompareEqualTo) {
        *ioHasBattery = 1;
    }

    CFTypeRef stateObj = CFDictionaryGetValue(desc, CFSTR(kIOPSPowerSourceStateKey));
    *ioSource = id_power_parse_source_string(stateObj, *ioSource);

    CFTypeRef chargingObj = CFDictionaryGetValue(desc, CFSTR(kIOPSIsChargingKey));
    if (chargingObj && CFGetTypeID(chargingObj) == CFBooleanGetTypeID() &&
        CFBooleanGetValue((CFBooleanRef)chargingObj)) {
        *ioIsCharging = 1;
        *ioHasBattery = 1;
    }

    int32_t pct = -1;
    if (id_power_read_capacity_percent(desc, &pct)) {
        *ioPercent = pct;
        *ioHasBattery = 1;
    }
}

int32_t id_macos_power_status(
    int32_t *out_source,
    int32_t *out_has_battery,
    int32_t *out_is_charging,
    int32_t *out_percent
) {
    @autoreleasepool {
        int32_t source = 0;
        int32_t hasBattery = 0;
        int32_t isCharging = 0;
        int32_t percent = -1;

        CFTypeRef blob = IOPSCopyPowerSourcesInfo();
        if (!blob) {
            id_power_write_status_outputs(
                out_source, out_has_battery, out_is_charging, out_percent,
                0, 0, 0, -1
            );
            return 0;
        }

        CFStringRef providing = IOPSGetProvidingPowerSourceType(blob);
        source = id_power_parse_source_string(providing, source);

        CFArrayRef list = IOPSCopyPowerSourcesList(blob);
        if (list) {
            CFIndex count = CFArrayGetCount(list);
            for (CFIndex i = 0; i < count; i++) {
                CFTypeRef elem = CFArrayGetValueAtIndex(list, i);
                if (!elem) continue;
                CFDictionaryRef desc = IOPSGetPowerSourceDescription(blob, elem);
                if (!desc || CFGetTypeID(desc) != CFDictionaryGetTypeID()) continue;
                id_power_merge_source_description(desc, &source, &hasBattery, &isCharging, &percent);
            }
            CFRelease(list);
        }
        CFRelease(blob);

        id_power_write_status_outputs(
            out_source, out_has_battery, out_is_charging, out_percent,
            source, hasBattery, isCharging, percent
        );
        return 1;
    }
}

typedef void (*id_power_change_cb_t)(void);
static os_unfair_lock gPowerWatchLock = OS_UNFAIR_LOCK_INIT;
static int gPowerNotifyToken = NOTIFY_TOKEN_INVALID;
static dispatch_queue_t gPowerNotifyQueue = nil;
static id_power_change_cb_t gPowerChangeCb = NULL;

// Register event-driven Darwin notification for AC <-> Battery power-source transitions
// (`com.apple.system.powersources.source`) so macOS reacts instantly with zero polling wakeups.
// Returns 1 on success, 0 on failure.
int32_t id_macos_power_source_watch_start(id_power_change_cb_t cb) {
    os_unfair_lock_lock(&gPowerWatchLock);
    gPowerChangeCb = cb;
    if (gPowerNotifyToken != NOTIFY_TOKEN_INVALID) {
        os_unfair_lock_unlock(&gPowerWatchLock);
        return 1;
    }
    if (!gPowerNotifyQueue) {
        gPowerNotifyQueue = dispatch_queue_create("com.mrlyc.idis.power-watch", DISPATCH_QUEUE_SERIAL);
    }
    int token = NOTIFY_TOKEN_INVALID;
    uint32_t st = notify_register_dispatch(
        "com.apple.system.powersources.source",
        &token,
        gPowerNotifyQueue,
        ^(int firedToken) {
            (void)firedToken;
            os_unfair_lock_lock(&gPowerWatchLock);
            id_power_change_cb_t fn = gPowerChangeCb;
            os_unfair_lock_unlock(&gPowerWatchLock);
            if (fn) {
                fn();
            }
        }
    );
    if (st == NOTIFY_STATUS_OK && token != NOTIFY_TOKEN_INVALID) {
        gPowerNotifyToken = token;
        os_unfair_lock_unlock(&gPowerWatchLock);
        return 1;
    }
    os_unfair_lock_unlock(&gPowerWatchLock);
    return 0;
}

void id_macos_power_source_watch_stop(void) {
    os_unfair_lock_lock(&gPowerWatchLock);
    gPowerChangeCb = NULL;
    int token = gPowerNotifyToken;
    gPowerNotifyToken = NOTIFY_TOKEN_INVALID;
    os_unfair_lock_unlock(&gPowerWatchLock);
    if (token != NOTIFY_TOKEN_INVALID) {
        notify_cancel(token);
    }
}

#include <mach/mach.h>

int id_macos_process_resources(uint64_t *out_rss_bytes, uint64_t *out_threads) {
    int ok = 0;
    if (out_rss_bytes) {
        struct mach_task_basic_info info;
        mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
        if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
            *out_rss_bytes = (uint64_t)info.resident_size;
            ok = 1;
        }
    }
    if (out_threads) {
        thread_act_array_t threads = NULL;
        mach_msg_type_number_t thread_count = 0;
        if (task_threads(mach_task_self(), &threads, &thread_count) == KERN_SUCCESS) {
            *out_threads = (uint64_t)thread_count;
            if (threads) {
                for (mach_msg_type_number_t i = 0; i < thread_count; i++) {
                    mach_port_deallocate(mach_task_self(), threads[i]);
                }
                vm_deallocate(mach_task_self(), (vm_address_t)threads, thread_count * sizeof(thread_act_t));
            }
            ok = 1;
        }
    }
    return ok;
}
