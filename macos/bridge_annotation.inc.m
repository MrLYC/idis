// Native macOS per-display dual-layer transparent overlay + global hotkeys.
//
// Layer 1 — Collaboration Layer (`IDAnnotationPanel` / `IDAnnotationOverlayView`):
//   - `NSWindowSharingReadOnly` (captured by ScreenCaptureKit & continuous screenshots, visible to Host & Viewers).
//   - Subview order: `blurContainerView` (reusable `NSVisualEffectView` single-window frosted-glass privacy blur
//     with live Z-order exposed-region tracking) BELOW `IDAnnotationOverlayView` (click ripples + smooth Bezier strokes).
//   - Zero screen border highlight and zero Host-only status pills.
//
#include <math.h>

// Layer 2 — Host-Only HUD Layer (`IDHostHudPanel` / `IDHostHudView`):
//   - `NSWindowSharingNone`, `ignoresMouseEvents = YES`, `level = NSScreenSaverWindowLevel + 1`.
//   - Visible ONLY on the Host Mac; NEVER captured by ScreenCaptureKit, viewer streams, or continuous screenshots.
//   - Renders Host-only share badge, transient status card, transient OSD toast, and screen-identify card.

#import <QuartzCore/QuartzCore.h>

#define ID_MAX_GLOBAL_HOTKEYS 32
#define ID_PRIVACY_MAX_BLUR_RECTS 24u
static NSString *const kIDPrivacyBadgeIdentifier = @"idis.privacy.badge";
static NSString *const kIDPrivacyBadgeLabelIdentifier = @"idis.privacy.badge.label";
static NSString *const kIDPrivacyTintIdentifier = @"idis.privacy.tint";

typedef void (*id_annotation_host_cb_t)(uint32_t display_id, int32_t kind, float x, float y);
typedef void (*id_global_hotkey_cb_t)(int32_t slot_id, uint32_t cursor_display_id);

static os_unfair_lock gAnnotCbLock = OS_UNFAIR_LOCK_INIT;
static id_annotation_host_cb_t gAnnotHostCb = NULL;
static id_global_hotkey_cb_t gGlobalHotkeyCb = NULL;
static EventHandlerRef gGlobalHotkeyHandlerRef = NULL;
static EventHotKeyRef gGlobalHotkeyRefs[ID_MAX_GLOBAL_HOTKEYS] = { NULL };

// Forward declarations for helpers shared between view/panel implementations.
static void id_annotation_hide_panel_if_idle(NSWindow *win);

static BOOL id_annotation_has_gui_session(void) {
    CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
    if (!sess) return NO;
    CFRelease(sess);
    return YES;
}

static void id_annotation_ensure_nsapp(void) {
    if (!NSApp) {
        [NSApplication sharedApplication];
    }
}

static uint64_t id_annotation_unix_ms(void) {
    NSTimeInterval sec = [[NSDate date] timeIntervalSince1970];
    return sec > 0.0 ? (uint64_t)(sec * 1000.0) : 0ULL;
}

static NSString *id_annotation_dict_string(NSDictionary *dict, NSString *key, NSString *fallback) {
    if (![dict isKindOfClass:[NSDictionary class]]) return fallback;
    id raw = dict[key];
    if ([raw isKindOfClass:[NSString class]] && [(NSString *)raw length] > 0) {
        return (NSString *)raw;
    }
    return fallback;
}

static uint64_t id_annotation_dict_u64(NSDictionary *dict, NSString *key) {
    if (![dict isKindOfClass:[NSDictionary class]]) return 0ULL;
    id raw = dict[key];
    return [raw isKindOfClass:[NSNumber class]] ? [raw unsignedLongLongValue] : 0ULL;
}

static CGFloat id_annotation_fade_alpha(uint64_t nowMs, uint64_t expiresMs, uint64_t fadeMs) {
    if (expiresMs == 0ULL || nowMs >= expiresMs) return 0.0;
    uint64_t rem = expiresMs - nowMs;
    if (fadeMs > 0ULL && rem < fadeMs) {
        return (CGFloat)rem / (CGFloat)fadeMs;
    }
    return 1.0;
}

static void id_annotation_parse_hex(NSString *hex, CGFloat *r, CGFloat *g, CGFloat *b) {
    *r = 0.784;
    *g = 0.361;
    *b = 0.361;
    if (![hex isKindOfClass:[NSString class]]) return;
    NSString *s = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 7 && [s hasPrefix:@"#"]) {
        unsigned int val = 0;
        NSScanner *sc = [NSScanner scannerWithString:[s substringFromIndex:1]];
        if ([sc scanHexInt:&val]) {
            *r = ((val >> 16) & 0xFFu) / 255.0;
            *g = ((val >> 8) & 0xFFu) / 255.0;
            *b = (val & 0xFFu) / 255.0;
        }
    }
}

static void id_annotation_emit_host_event(uint32_t displayID, int32_t kind, CGPoint normPt) {
    os_unfair_lock_lock(&gAnnotCbLock);
    id_annotation_host_cb_t fn = gAnnotHostCb;
    os_unfair_lock_unlock(&gAnnotCbLock);
    if (fn) {
        float nx = (float)fmax(0.0, fmin(1.0, normPt.x));
        float ny = (float)fmax(0.0, fmin(1.0, normPt.y));
        fn(displayID, kind, nx, ny);
    }
}

static uint8_t id_annotation_event_mod_mask(NSEventModifierFlags flags) {
    // Matches Rust KEY_MOD_* bitmask: 1=Shift, 2=Ctrl, 4=Opt/Alt, 8=Cmd.
    // Ignores CapsLock, Fn, NumPad, etc.
    uint8_t mask = 0;
    if (flags & NSEventModifierFlagShift) mask |= 1u;
    if (flags & NSEventModifierFlagControl) mask |= 2u;
    if (flags & NSEventModifierFlagOption) mask |= 4u;
    if (flags & NSEventModifierFlagCommand) mask |= 8u;
    return mask;
}

static NSRect id_annotation_cocoa_frame_for_display(uint32_t displayID) {
    CGRect cgBounds = CGDisplayBounds((CGDirectDisplayID)displayID);
    if (cgBounds.size.width < 64.0 || cgBounds.size.height < 64.0) {
        return NSZeroRect;
    }
    CGFloat mainH = CGDisplayBounds(CGMainDisplayID()).size.height;
    if (mainH < 64.0) mainH = cgBounds.size.height;
    CGFloat cocoaY = mainH - (cgBounds.origin.y + cgBounds.size.height);
    return NSMakeRect(cgBounds.origin.x, cocoaY, cgBounds.size.width, cgBounds.size.height);
}

// =========================================================================
// Layer 1 Helpers: Z-order Exposed-Region Privacy Blur Geometry
// =========================================================================

static void id_append_nonempty_rect(
    NSMutableArray<NSValue *> *out,
    NSUInteger maxRects,
    CGFloat x,
    CGFloat y,
    CGFloat w,
    CGFloat h
) {
    if (out.count >= maxRects || w < 2.0 || h < 2.0) return;
    [out addObject:[NSValue valueWithRect:NSMakeRect(x, y, w, h)]];
}

static void id_subtract_one_rect(
    CGRect r,
    CGRect occ,
    NSMutableArray<NSValue *> *out,
    NSUInteger maxRects
) {
    if (out.count >= maxRects) return;
    CGRect inter = CGRectIntersection(r, occ);
    if (CGRectIsNull(inter) || CGRectIsEmpty(inter) || inter.size.width < 1.0 || inter.size.height < 1.0) {
        [out addObject:[NSValue valueWithRect:NSRectFromCGRect(r)]];
        return;
    }

    CGFloat rx0 = CGRectGetMinX(r), rx1 = CGRectGetMaxX(r);
    CGFloat ry0 = CGRectGetMinY(r), ry1 = CGRectGetMaxY(r);
    CGFloat ix0 = CGRectGetMinX(inter), ix1 = CGRectGetMaxX(inter);
    CGFloat iy0 = CGRectGetMinY(inter), iy1 = CGRectGetMaxY(inter);

    // Top, bottom, left-middle, right-middle disjoint strips of (R \ occ).
    id_append_nonempty_rect(out, maxRects, rx0, ry0, rx1 - rx0, iy0 - ry0);
    id_append_nonempty_rect(out, maxRects, rx0, iy1, rx1 - rx0, ry1 - iy1);
    id_append_nonempty_rect(out, maxRects, rx0, iy0, ix0 - rx0, iy1 - iy0);
    id_append_nonempty_rect(out, maxRects, ix1, iy0, rx1 - ix1, iy1 - iy0);
}

static NSArray<NSValue *> *id_subtract_rect_from_list(
    NSArray<NSValue *> *rects,
    CGRect occ,
    NSUInteger maxRects
) {
    NSMutableArray<NSValue *> *out = [NSMutableArray arrayWithCapacity:rects.count];
    for (NSValue *val in rects) {
        if (out.count >= maxRects) break;
        id_subtract_one_rect(NSRectToCGRect([val rectValue]), occ, out, maxRects);
    }
    return out;
}

static NSArray<NSValue *> *id_exposed_rects_for_target(
    CGRect clipped,
    NSArray<NSValue *> *occluders,
    NSUInteger maxRects
) {
    NSArray<NSValue *> *list = @[ [NSValue valueWithRect:NSRectFromCGRect(clipped)] ];
    for (NSValue *occVal in occluders) {
        list = id_subtract_rect_from_list(list, NSRectToCGRect([occVal rectValue]), maxRects);
        if (list.count == 0) break;
    }
    return list;
}

static NSRect id_cg_rect_to_display_cocoa_rect(CGRect cgR, CGRect dispBounds) {
    CGFloat localX = cgR.origin.x - dispBounds.origin.x;
    CGFloat localTop = cgR.origin.y - dispBounds.origin.y;
    CGFloat localCocoaY = dispBounds.size.height - (localTop + cgR.size.height);
    return NSMakeRect(localX, localCocoaY, cgR.size.width, cgR.size.height);
}

static void id_append_exposed_cocoa_rects(
    CGRect clipped,
    NSArray<NSValue *> *exposed,
    CGRect dispBounds,
    NSString *labelText,
    NSMutableArray<NSDictionary *> *out,
    NSUInteger maxTotal
) {
    if (exposed.count == 0 || out.count >= maxTotal) return;
    NSRect fullCocoaRect = id_cg_rect_to_display_cocoa_rect(clipped, dispBounds);
    NSMutableArray<NSValue *> *subRects = [NSMutableArray arrayWithCapacity:exposed.count];
    NSRect largestSubRect = NSZeroRect;
    CGFloat bestArea = -1.0;

    for (NSValue *val in exposed) {
        CGRect cgR = NSRectToCGRect([val rectValue]);
        if (cgR.size.width < 6.0 || cgR.size.height < 6.0) continue;
        NSRect cocoaR = id_cg_rect_to_display_cocoa_rect(cgR, dispBounds);
        [subRects addObject:[NSValue valueWithRect:cocoaR]];
        CGFloat area = cocoaR.size.width * cocoaR.size.height;
        if (area > bestArea) {
            bestArea = area;
            largestSubRect = cocoaR;
        }
    }
    if (subRects.count == 0) return;

    BOOL isOccluded = (subRects.count > 1) || !NSEqualRects([subRects[0] rectValue], fullCocoaRect);
    NSString *safeLabel = [labelText isKindOfClass:[NSString class]] ? labelText : @"";
    BOOL showBadge = (safeLabel.length > 0
        && largestSubRect.size.width >= 48.0
        && largestSubRect.size.height >= 32.0);
    [out addObject:@{
        @"rect": [NSValue valueWithRect:fullCocoaRect],
        @"sub_rects": [subRects copy],
        @"badge_rect": [NSValue valueWithRect:largestSubRect],
        @"occluded": @(isOccluded),
        @"badge": @(showBadge),
        @"label": safeLabel,
    }];
}

static BOOL id_window_clipped_bounds(
    NSDictionary *win,
    CGRect dispBounds,
    CGRect *outFull,
    CGRect *outClipped
) {
    id rawBounds = win[(id)kCGWindowBounds];
    if (![rawBounds isKindOfClass:[NSDictionary class]]) return NO;
    CGRect cgRect = CGRectZero;
    if (!CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)rawBounds, &cgRect)) {
        return NO;
    }
    CGRect clipped = CGRectIntersection(cgRect, dispBounds);
    if (CGRectIsNull(clipped) || CGRectIsEmpty(clipped) || clipped.size.width < 2.0 || clipped.size.height < 2.0) {
        return NO;
    }
    if (outFull) *outFull = cgRect;
    *outClipped = clipped;
    return YES;
}

static BOOL id_privacy_is_system_shell_owner(NSString *owner) {
    if (![owner isKindOfClass:[NSString class]] || owner.length == 0) return YES;
    static NSSet<NSString *> *shellOwners = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shellOwners = [NSSet setWithArray:@[
            @"Dock",
            @"WindowManager",
            @"WindowServer",
            @"Window Server",
            @"ControlCenter",
            @"Control Center",
            @"Wallpaper",
            @"NotificationCenter",
            @"Notification Center",
            @"SystemUIServer",
            @"Spotlight",
            @"loginwindow",
            @"ScreenSaverEngine",
            @"UniversalControl",
            @"CoreServicesUIAgent",
            @"AirPlayUIAgent",
            @"OSDUIHelper",
            @"TextInputMenuAgent",
            @"TextInputSwitcher",
            @"AutoFill",
            @"CursorUIViewService",
        ]];
    });
    return [shellOwners containsObject:owner];
}

static BOOL id_privacy_window_backing_opaque(NSDictionary *win) {
    id rawLayer = win[(id)kCGWindowLayer];
    if (![rawLayer isKindOfClass:[NSNumber class]] || [rawLayer intValue] != 0) return NO;

    id rawOnscreen = win[(id)kCGWindowIsOnscreen];
    if ([rawOnscreen isKindOfClass:[NSNumber class]] && ![rawOnscreen boolValue]) return NO;

    id rawAlpha = win[(id)kCGWindowAlpha];
    double alpha = [rawAlpha isKindOfClass:[NSNumber class]] ? [rawAlpha doubleValue] : 1.0;
    if (alpha < 0.95) return NO;

    id rawSharing = win[(id)kCGWindowSharingState];
    if ([rawSharing isKindOfClass:[NSNumber class]] && [rawSharing intValue] == kCGWindowSharingNone) {
        return NO;
    }

    id rawMem = win[(id)kCGWindowMemoryUsage];
    if (![rawMem isKindOfClass:[NSNumber class]] || [rawMem unsignedLongLongValue] == 0ULL) {
        return NO;
    }
    return YES;
}

static BOOL id_is_strict_opaque_occluder(
    NSDictionary *win,
    CGRect dispBounds,
    CGRect clipped,
    NSMutableDictionary<NSNumber *, NSNumber *> *regularCache
) {
    if (!id_privacy_window_backing_opaque(win)) return NO;

    id rawPid = win[(id)kCGWindowOwnerPID];
    pid_t pid = [rawPid isKindOfClass:[NSNumber class]] ? (pid_t)[rawPid intValue] : 0;
    if (!id_is_regular_gui_pid(pid, regularCache)) return NO;

    NSString *owner = win[(id)kCGWindowOwnerName];
    if (id_privacy_is_system_shell_owner(owner)) return NO;

    NSString *rawTitle = win[(id)kCGWindowName];
    NSString *title = [rawTitle isKindOfClass:[NSString class]]
        ? [rawTitle stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
        : @"";
    if (id_is_skipped_shareable_window(owner, title)) return NO;

    if (title.length == 0
        && clipped.size.width >= dispBounds.size.width * 0.96
        && clipped.size.height >= dispBounds.size.height * 0.96) {
        return NO;
    }
    return YES;
}

static BOOL id_privacy_window_rule_eligible(
    NSDictionary *win,
    CGRect fullRect,
    NSString **outOwner,
    NSString **outTitle
) {
    if (fullRect.size.width < 40.0 || fullRect.size.height < 40.0) return NO;
    id rawLayer = win[(id)kCGWindowLayer];
    int layer = [rawLayer isKindOfClass:[NSNumber class]] ? [rawLayer intValue] : -1;
    if (layer != 0 && layer != 3) return NO;

    id rawAlpha = win[(id)kCGWindowAlpha];
    if ([rawAlpha isKindOfClass:[NSNumber class]] && [rawAlpha doubleValue] <= 0.01) return NO;

    NSString *owner = win[(id)kCGWindowOwnerName];
    if (id_privacy_is_system_shell_owner(owner)) return NO;

    NSString *rawTitle = win[(id)kCGWindowName];
    NSString *winTitle = [rawTitle isKindOfClass:[NSString class]] ? rawTitle : @"";
    if (id_is_skipped_shareable_window(owner, winTitle)) return NO;

    *outOwner = owner;
    *outTitle = winTitle;
    return YES;
}

static NSString *id_privacy_window_display_name(NSDictionary *win) {
    NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    id rawOwner = win[(id)kCGWindowOwnerName];
    id rawTitle = win[(id)kCGWindowName];
    NSString *owner = [rawOwner isKindOfClass:[NSString class]]
        ? [(NSString *)rawOwner stringByTrimmingCharactersInSet:ws] : @"";
    NSString *title = [rawTitle isKindOfClass:[NSString class]]
        ? [(NSString *)rawTitle stringByTrimmingCharactersInSet:ws] : @"";

    NSString *name = nil;
    if (owner.length > 0 && title.length > 0 && [owner caseInsensitiveCompare:title] != NSOrderedSame) {
        NSRange prefix = [title rangeOfString:owner options:(NSCaseInsensitiveSearch | NSAnchoredSearch)];
        name = (prefix.location == 0)
            ? title
            : [NSString stringWithFormat:@"%@ · %@", owner, title];
    } else if (owner.length > 0) {
        name = owner;
    } else if (title.length > 0) {
        name = title;
    } else {
        name = @"已遮罩窗口";
    }
    if (name.length > 36u) {
        NSRange seq = [name rangeOfComposedCharacterSequenceAtIndex:35u];
        NSString *cut = [[name substringToIndex:seq.location] stringByTrimmingCharactersInSet:ws];
        return [cut stringByAppendingString:@"…"];
    }
    return name;
}

static BOOL id_privacy_match_window_rule(
    NSDictionary *win,
    CGRect fullRect,
    NSArray<NSDictionary *> *rules,
    NSString **outLabel
) {
    if (rules.count == 0) return NO;
    NSString *owner = nil;
    NSString *winTitle = nil;
    if (!id_privacy_window_rule_eligible(win, fullRect, &owner, &winTitle)) return NO;

    for (NSDictionary *rule in rules) {
        NSString *ruleApp = rule[@"app"];
        if (![ruleApp isKindOfClass:[NSString class]] || ruleApp.length == 0) continue;
        if ([owner caseInsensitiveCompare:ruleApp] != NSOrderedSame) continue;

        NSString *ruleTitle = rule[@"title"];
        if ([ruleTitle isKindOfClass:[NSString class]] && ruleTitle.length > 0) {
            if ([winTitle rangeOfString:ruleTitle options:NSCaseInsensitiveSearch].location == NSNotFound) {
                continue;
            }
        }
        *outLabel = id_privacy_window_display_name(win);
        return YES;
    }
    return NO;
}

static BOOL id_privacy_match_target_window(
    NSDictionary *win,
    CGRect fullRect,
    NSSet<NSNumber *> *targetIDs,
    NSArray<NSDictionary *> *rules,
    NSString **outLabel
) {
    uint32_t wid = (uint32_t)[win[(id)kCGWindowNumber] unsignedIntValue];
    if ([targetIDs containsObject:@(wid)]) {
        *outLabel = id_privacy_window_display_name(win);
        return YES;
    }
    return id_privacy_match_window_rule(win, fullRect, rules, outLabel);
}

static NSArray<NSDictionary *> *id_compute_privacy_blur_rects_for_display(
    uint32_t displayID,
    NSSet<NSNumber *> *targetIDs,
    NSArray<NSDictionary *> *rules
) {
    if (displayID == 0 || (targetIDs.count == 0 && rules.count == 0)) return @[];
    CGRect dispBounds = CGDisplayBounds((CGDirectDisplayID)displayID);
    if (dispBounds.size.width < 64.0 || dispBounds.size.height < 64.0) return @[];

    CFArrayRef winList = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (!winList) return @[];

    NSArray *windows = (__bridge NSArray *)winList;
    pid_t selfPid = getpid();
    NSMutableArray<NSValue *> *occluders = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *results = [NSMutableArray array];
    NSMutableDictionary<NSNumber *, NSNumber *> *regularCache = [NSMutableDictionary dictionary];

    for (id item in windows) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *win = (NSDictionary *)item;
        if ((pid_t)[win[(id)kCGWindowOwnerPID] intValue] == selfPid) continue;

        CGRect fullRect = CGRectZero;
        CGRect clipped = CGRectZero;
        if (!id_window_clipped_bounds(win, dispBounds, &fullRect, &clipped)) continue;

        NSString *matchedLabel = nil;
        if (id_privacy_match_target_window(win, fullRect, targetIDs, rules, &matchedLabel)) {
            if (results.count < ID_PRIVACY_MAX_BLUR_RECTS) {
                NSArray<NSValue *> *exposed = id_exposed_rects_for_target(clipped, occluders, ID_PRIVACY_MAX_BLUR_RECTS);
                id_append_exposed_cocoa_rects(clipped, exposed, dispBounds, matchedLabel, results, ID_PRIVACY_MAX_BLUR_RECTS);
            }
            [occluders addObject:[NSValue valueWithRect:NSRectFromCGRect(clipped)]];
        } else if (id_is_strict_opaque_occluder(win, dispBounds, clipped, regularCache)) {
            [occluders addObject:[NSValue valueWithRect:NSRectFromCGRect(clipped)]];
        }
    }

    CFRelease(winList);
    return results;
}

// =========================================================================
// Layer 1 Helpers: Click Ripples & Smooth Bezier Strokes
// =========================================================================

static NSUInteger id_annotation_count_active_ripples(
    NSArray<NSDictionary *> *ripples,
    uint64_t nowMs,
    uint64_t maxAgeMs
) {
    NSUInteger count = 0;
    for (id item in ripples) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        uint64_t tsMs = id_annotation_dict_u64((NSDictionary *)item, @"ts_ms");
        if (tsMs == 0ULL || tsMs > nowMs + 500ULL) continue;
        uint64_t age = (nowMs >= tsMs) ? (nowMs - tsMs) : 0ULL;
        if (age < maxAgeMs) count++;
    }
    return count;
}

static BOOL id_annotation_has_active_laser(NSArray<NSDictionary *> *strokes, uint64_t nowMs) {
    for (id item in strokes) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *st = (NSDictionary *)item;
        if (![st[@"laser"] boolValue]) continue;
        BOOL finished = [st[@"finished"] boolValue];
        uint64_t updatedMs = id_annotation_dict_u64(st, @"updated_ms");
        if (!finished || nowMs <= updatedMs + 2800ULL) {
            return YES;
        }
    }
    return NO;
}

static CGFloat id_annotation_stroke_alpha(NSDictionary *st, uint64_t nowMs) {
    BOOL isLaser = [st[@"laser"] boolValue];
    BOOL finished = [st[@"finished"] boolValue];
    uint64_t updatedMs = id_annotation_dict_u64(st, @"updated_ms");
    if (!isLaser || !finished || nowMs <= updatedMs) {
        return 1.0;
    }
    uint64_t age = nowMs - updatedMs;
    if (age >= 2800ULL) return 0.0;
    if (age > 1500ULL) {
        return fmax(0.0, 1.0 - ((double)(age - 1500ULL) / 1300.0));
    }
    return 1.0;
}

static void id_annotation_draw_ripple(
    CGContextRef ctx,
    NSDictionary *rip,
    CGFloat w,
    CGFloat h,
    uint64_t nowMs
) {
    if (![rip isKindOfClass:[NSDictionary class]]) return;
    uint64_t tsMs = id_annotation_dict_u64(rip, @"ts_ms");
    if (tsMs == 0ULL || tsMs > nowMs + 500ULL) return;
    uint64_t age = (nowMs >= tsMs) ? (nowMs - tsMs) : 0ULL;
    if (age > 500ULL) return;

    double nx = [rip[@"x"] isKindOfClass:[NSNumber class]] ? [rip[@"x"] doubleValue] : -1.0;
    double ny = [rip[@"y"] isKindOfClass:[NSNumber class]] ? [rip[@"y"] doubleValue] : -1.0;
    if (nx < 0.0 || nx > 1.0 || ny < 0.0 || ny > 1.0) return;

    double t = (double)age / 500.0;
    double ease = 1.0 - (1.0 - t) * (1.0 - t);
    CGFloat radius = (CGFloat)(8.0 + 28.0 * ease);
    CGFloat alpha = (CGFloat)(0.78 * (1.0 - t));
    CGFloat cx = (CGFloat)(nx * w);
    CGFloat cy = (CGFloat)(ny * h);

    CGFloat r = 0.35, g = 0.68, b = 0.96;
    id_annotation_parse_hex(rip[@"color"], &r, &g, &b);

    CGRect outerRect = CGRectMake(cx - radius, cy - radius, radius * 2.0, radius * 2.0);
    CGContextSaveGState(ctx);
    CGContextSetLineWidth(ctx, 4.5);
    CGContextSetRGBStrokeColor(ctx, 0.0, 0.0, 0.0, 0.38 * alpha);
    CGContextStrokeEllipseInRect(ctx, outerRect);

    CGContextSetLineWidth(ctx, 2.5);
    CGContextSetRGBStrokeColor(ctx, r, g, b, alpha);
    CGContextStrokeEllipseInRect(ctx, outerRect);

    if (t < 0.75) {
        CGFloat innerR = radius * 0.56;
        CGRect innerRect = CGRectMake(cx - innerR, cy - innerR, innerR * 2.0, innerR * 2.0);
        CGContextSetLineWidth(ctx, 1.5);
        CGContextSetRGBStrokeColor(ctx, r, g, b, alpha * 0.55);
        CGContextStrokeEllipseInRect(ctx, innerRect);
    }
    CGContextRestoreGState(ctx);
}

static CGMutablePathRef id_annotation_build_stroke_path(NSArray *pts, CGFloat w, CGFloat h) {
    NSArray *p0 = pts[0];
    if (![p0 isKindOfClass:[NSArray class]] || p0.count < 2) return NULL;

    CGMutablePathRef path = CGPathCreateMutable();
    CGPoint firstPt = CGPointMake([p0[0] doubleValue] * w, [p0[1] doubleValue] * h);
    CGPathMoveToPoint(path, NULL, firstPt.x, firstPt.y);

    if (pts.count == 1) {
        CGPathAddLineToPoint(path, NULL, firstPt.x + 0.5, firstPt.y + 0.5);
        return path;
    }

    CGPoint prev = firstPt;
    for (NSUInteger i = 1; i < pts.count; i++) {
        NSArray *pi = pts[i];
        if (![pi isKindOfClass:[NSArray class]] || pi.count < 2) continue;
        CGPoint cur = CGPointMake([pi[0] doubleValue] * w, [pi[1] doubleValue] * h);
        CGPoint mid = CGPointMake((prev.x + cur.x) * 0.5, (prev.y + cur.y) * 0.5);
        CGPathAddQuadCurveToPoint(path, NULL, prev.x, prev.y, mid.x, mid.y);
        prev = cur;
    }
    CGPathAddLineToPoint(path, NULL, prev.x, prev.y);
    return path;
}

static void id_annotation_draw_stroke(
    CGContextRef ctx,
    NSDictionary *st,
    CGFloat w,
    CGFloat h,
    CGFloat scaleFactor,
    uint64_t nowMs
) {
    if (![st isKindOfClass:[NSDictionary class]]) return;
    NSArray *pts = st[@"points"];
    if (![pts isKindOfClass:[NSArray class]] || pts.count == 0) return;

    CGFloat alpha = id_annotation_stroke_alpha(st, nowMs);
    if (alpha <= 0.001) return;

    CGMutablePathRef path = id_annotation_build_stroke_path(pts, w, h);
    if (!path) return;

    CGFloat r = 0.784, g = 0.361, b = 0.361;
    id_annotation_parse_hex(st[@"color"], &r, &g, &b);
    double rawWidth = [st[@"width"] doubleValue];
    if (rawWidth < 1.5) rawWidth = 4.0;
    CGFloat strokeW = (CGFloat)rawWidth * scaleFactor;

    // Subtle dark contrast halo so bright ink remains crisp over light desktops.
    CGContextSaveGState(ctx);
    CGContextAddPath(ctx, path);
    CGContextSetLineWidth(ctx, strokeW + 2.5);
    CGContextSetRGBStrokeColor(ctx, 0.0, 0.0, 0.0, 0.42 * alpha);
    CGContextStrokePath(ctx);

    CGContextAddPath(ctx, path);
    CGContextSetLineWidth(ctx, strokeW);
    CGContextSetRGBStrokeColor(ctx, r, g, b, alpha);
    CGContextStrokePath(ctx);
    CGContextRestoreGState(ctx);
    CGPathRelease(path);
}

// =========================================================================
// Layer 1: IDAnnotationOverlayView & IDAnnotationPanel
// =========================================================================

@interface IDAnnotationOverlayView : NSView
@property (nonatomic, assign) uint32_t displayID;
@property (nonatomic, copy) NSArray<NSDictionary *> *strokes;
@property (nonatomic, copy) NSArray<NSDictionary *> *ripples;
@property (nonatomic, assign) BOOL drawMode;
@property (nonatomic, copy) NSString *drawColor;
@property (nonatomic, assign) BOOL drawLaser;
@property (nonatomic, assign) BOOL ipadDrawMode;
@property (nonatomic, copy) NSString *ipadDrawColor;
@property (nonatomic, assign) uint32_t exitHotkeyVK;
@property (nonatomic, assign) uint8_t exitHotkeyMods;
@property (nonatomic, copy) NSString *exitHotkeyLabel;
@property (nonatomic, assign) BOOL suppressDoubleClickStroke;
@property (nonatomic, strong) NSTimer *animTimer;
- (void)refreshAnimTimer;
@end

@implementation IDAnnotationOverlayView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        _strokes = @[];
        _ripples = @[];
        _exitHotkeyVK = 53u;
        _exitHotkeyMods = 0u;
        _exitHotkeyLabel = @"Esc";
        _suppressDoubleClickStroke = NO;
    }
    return self;
}

- (BOOL)isFlipped {
    return YES;
}

- (CALayer *)makeBackingLayer {
    CALayer *layer = [super makeBackingLayer];
    if (@available(macOS 10.12, *)) {
        layer.contentsFormat = kCAContentsFormatRGBA8Uint;
    }
    layer.opaque = NO;
    return layer;
}

- (BOOL)acceptsFirstResponder {
    return self.drawMode;
}

- (void)resetCursorRects {
    [super resetCursorRects];
    if (self.drawMode) {
        [self addCursorRect:self.bounds cursor:[NSCursor crosshairCursor]];
    }
}

- (CGPoint)normalizedPointForEvent:(NSEvent *)event {
    NSPoint local = [self convertPoint:event.locationInWindow fromView:nil];
    CGFloat w = self.bounds.size.width > 1.0 ? self.bounds.size.width : 1.0;
    CGFloat h = self.bounds.size.height > 1.0 ? self.bounds.size.height : 1.0;
    return CGPointMake(fmax(0.0, fmin(1.0, local.x / w)), fmax(0.0, fmin(1.0, local.y / h)));
}

- (void)mouseDown:(NSEvent *)event {
    if (!self.drawMode) return;
    if (event.clickCount == 2) {
        self.suppressDoubleClickStroke = YES;
        // Double-click: undo host's last stroke without starting a new stroke.
        id_annotation_emit_host_event(self.displayID, 4, CGPointZero);
        return;
    }
    self.suppressDoubleClickStroke = NO;
    id_annotation_emit_host_event(self.displayID, 0, [self normalizedPointForEvent:event]);
}

- (void)mouseDragged:(NSEvent *)event {
    if (!self.drawMode || self.suppressDoubleClickStroke) return;
    id_annotation_emit_host_event(self.displayID, 1, [self normalizedPointForEvent:event]);
}

- (void)mouseUp:(NSEvent *)event {
    if (!self.drawMode) return;
    if (self.suppressDoubleClickStroke) {
        self.suppressDoubleClickStroke = NO;
        return;
    }
    id_annotation_emit_host_event(self.displayID, 2, [self normalizedPointForEvent:event]);
}

- (void)otherMouseDown:(NSEvent *)event {
    if (self.drawMode && event.buttonNumber == 2) {
        // Middle-click: pause host drawing immediately (keep strokes on screen, restore normal mouse).
        id_annotation_emit_host_event(self.displayID, 3, CGPointZero);
        return;
    }
    [super otherMouseDown:event];
}

- (void)onHostMenuPause:(id)sender {
    (void)sender;
    id_annotation_emit_host_event(self.displayID, 3, CGPointZero);
}

- (void)onHostMenuUndo:(id)sender {
    (void)sender;
    id_annotation_emit_host_event(self.displayID, 4, CGPointZero);
}

- (void)onHostMenuClearScreen:(id)sender {
    (void)sender;
    id_annotation_emit_host_event(self.displayID, 5, CGPointZero);
}

- (void)onHostMenuExitAndClear:(id)sender {
    (void)sender;
    id_annotation_emit_host_event(self.displayID, 6, CGPointZero);
}

- (NSMenuItem *)hostDrawMenuItemWithTitle:(NSString *)title action:(SEL)action {
    NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
    item.target = self;
    return item;
}

- (void)rightMouseDown:(NSEvent *)event {
    if (!self.drawMode) return;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@""];
    menu.autoenablesItems = NO;
    [menu addItem:[self hostDrawMenuItemWithTitle:@"暂停涂鸦（保留笔迹）" action:@selector(onHostMenuPause:)]];
    [menu addItem:[self hostDrawMenuItemWithTitle:@"撤销上一笔" action:@selector(onHostMenuUndo:)]];
    [menu addItem:[self hostDrawMenuItemWithTitle:@"清空本屏" action:@selector(onHostMenuClearScreen:)]];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItem:[self hostDrawMenuItemWithTitle:@"退出并清屏" action:@selector(onHostMenuExitAndClear:)]];
    [menu popUpMenuPositioningItem:nil atLocation:pt inView:self];
}

- (void)keyDown:(NSEvent *)event {
    if (self.drawMode) {
        uint8_t mods = id_annotation_event_mod_mask(event.modifierFlags);
        if ((uint32_t)event.keyCode == self.exitHotkeyVK && mods == (self.exitHotkeyMods & 0x0Fu)) {
            // Configured exit hotkey exits Host drawing mode immediately back to click-through.
            id_annotation_emit_host_event(self.displayID, 3, CGPointZero);
            return;
        }
    }
    [super keyDown:event];
}

- (void)refreshAnimTimer {
    uint64_t nowMs = id_annotation_unix_ms();
    BOOL hasAnim = id_annotation_has_active_laser(self.strokes, nowMs)
        || id_annotation_count_active_ripples(self.ripples, nowMs, 520ULL) > 0;
    if (hasAnim) {
        if (!self.animTimer) {
            __weak typeof(self) weakSelf = self;
            self.animTimer = [NSTimer scheduledTimerWithTimeInterval:(1.0 / 30.0)
                                                             repeats:YES
                                                               block:^(NSTimer * _Nonnull t) {
                IDAnnotationOverlayView *strongSelf = weakSelf;
                if (!strongSelf) {
                    [t invalidate];
                    return;
                }
                [strongSelf setNeedsDisplay:YES];
                [strongSelf refreshAnimTimer];
            }];
        }
        return;
    }
    if (self.animTimer) {
        [self.animTimer invalidate];
        self.animTimer = nil;
    }
    id_annotation_hide_panel_if_idle(self.window);
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    CGContextRef ctx = [[NSGraphicsContext currentContext] CGContext];
    if (!ctx) return;

    CGContextClearRect(ctx, self.bounds);
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;
    if (w < 2.0 || h < 2.0) return;

    CGFloat scaleFactor = fmax(0.75, fmin(2.2, h / 1080.0));
    uint64_t nowMs = id_annotation_unix_ms();

    CGContextSetLineCap(ctx, kCGLineCapRound);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);

    for (NSDictionary *rip in self.ripples) {
        id_annotation_draw_ripple(ctx, rip, w, h, nowMs);
    }
    for (NSDictionary *st in self.strokes) {
        id_annotation_draw_stroke(ctx, st, w, h, scaleFactor, nowMs);
    }
}

@end

@interface IDAnnotationPanel : NSPanel
@property (nonatomic, assign) uint32_t displayID;
@property (nonatomic, strong) NSView *blurContainerView;
@property (nonatomic, strong) IDAnnotationOverlayView *overlayView;
@property (nonatomic, strong) NSMutableArray<NSVisualEffectView *> *blurViews;
@property (nonatomic, strong) NSMutableArray<NSString *> *blurMaskKeys;
@property (nonatomic, assign) BOOL privacyBlurEnabled;
@property (nonatomic, copy) NSSet<NSNumber *> *privacyWindowIDs;
@property (nonatomic, copy) NSString *privacyMaskLabel;
@property (nonatomic, copy) NSString *privacyMaskStyle;
@property (nonatomic, copy) NSString *privacyMaskColor;
@property (nonatomic, copy) NSArray<NSDictionary *> *privacyWindowRules;
@property (nonatomic, assign) BOOL lowPowerMode;
@property (nonatomic, strong) NSTimer *privacyTimer;
@property (nonatomic, assign) NSTimeInterval privacyTimerInterval;
@end

@implementation IDAnnotationPanel
- (BOOL)canBecomeKeyWindow {
    return self.overlayView.drawMode;
}
- (BOOL)canBecomeMainWindow {
    return NO;
}
@end

@class IDHostHudPanel;
static NSMutableDictionary<NSNumber *, IDAnnotationPanel *> *gAnnotationPanels = nil;
static NSMutableDictionary<NSNumber *, IDHostHudPanel *> *gHostHudPanels = nil;
static BOOL gOverlayIdleReclaimPending = NO;

static void id_overlay_configure_8bit_srgb(NSWindow *panel, NSView *view) {
    if (panel) {
        // Explicit sRGB + 8-bit RGBA prevents CoreAnimation from allocating 16-bit half-float
        // RGhA wide-gamut IOSurface backing stores (halves Retina overlay VRAM: 8 B/px -> 4 B/px).
        panel.colorSpace = [NSColorSpace sRGBColorSpace];
    }
    if (view) {
        view.wantsLayer = YES;
        if (@available(macOS 10.12, *)) {
            CALayer *layer = view.layer;
            if (layer) {
                layer.contentsFormat = kCAContentsFormatRGBA8Uint;
                layer.opaque = NO;
            }
        }
    }
}

static void id_overlay_schedule_idle_reclaim_if_empty(void) {
    if (gOverlayIdleReclaimPending) return;
    if ((gAnnotationPanels && gAnnotationPanels.count > 0)
        || (gHostHudPanels && gHostHudPanels.count > 0)) {
        return;
    }
    gOverlayIdleReclaimPending = YES;
    // Defer by one runloop turn so AppKit/CA finishes releasing the closed window backing stores
    // before we ask libmalloc to return freed dirty pages to the OS.
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            gOverlayIdleReclaimPending = NO;
            if ((!gAnnotationPanels || gAnnotationPanels.count == 0)
                && (!gHostHudPanels || gHostHudPanels.count == 0)) {
                malloc_zone_pressure_relief(NULL, 0);
            }
        }
    });
}

static void id_annotation_destroy_panel(NSNumber *key, IDAnnotationPanel *panel);

// =========================================================================
// Layer 1: Privacy Blur Subview Pool & Live Tracking Timer
// =========================================================================

static NSView *id_annotation_make_blur_badge(void) {
    NSTextField *lbl = [NSTextField labelWithString:@"🔒"];
    lbl.identifier = kIDPrivacyBadgeLabelIdentifier;
    lbl.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold];
    lbl.textColor = [NSColor colorWithWhite:1.0 alpha:0.94];
    lbl.alignment = NSTextAlignmentCenter;
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    [lbl sizeToFit];
    CGFloat w = ceil(lbl.frame.size.width) + 22.0;
    CGFloat h = ceil(lbl.frame.size.height) + 10.0;
    NSView *pill = [[NSView alloc] initWithFrame:NSMakeRect(0.0, 0.0, w, h)];
    pill.identifier = kIDPrivacyBadgeIdentifier;
    pill.wantsLayer = YES;
    pill.layer.backgroundColor = [NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.76].CGColor;
    pill.layer.cornerRadius = h * 0.5;
    pill.layer.masksToBounds = YES;
    pill.layer.borderWidth = 1.0;
    pill.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.20].CGColor;
    lbl.frame = NSMakeRect(
        floor((w - lbl.frame.size.width) * 0.5),
        floor((h - lbl.frame.size.height) * 0.5),
        lbl.frame.size.width,
        lbl.frame.size.height
    );
    [pill addSubview:lbl];
    pill.hidden = YES;
    return pill;
}

static NSVisualEffectView *id_annotation_make_blur_view(NSRect frame) {
    NSVisualEffectView *vev = [[NSVisualEffectView alloc] initWithFrame:frame];
    vev.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    vev.material = NSVisualEffectMaterialHUDWindow;
    vev.state = NSVisualEffectStateActive;
    vev.wantsLayer = YES;
    vev.layer.cornerRadius = 10.0;
    vev.layer.masksToBounds = YES;
    vev.layer.borderWidth = 1.0;
    vev.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18].CGColor;

    NSView *tint = [[NSView alloc] initWithFrame:vev.bounds];
    tint.identifier = kIDPrivacyTintIdentifier;
    tint.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    tint.wantsLayer = YES;
    tint.layer.backgroundColor = [NSColor colorWithRed:0.08 green:0.11 blue:0.18 alpha:0.32].CGColor;
    [vev addSubview:tint];

    [vev addSubview:id_annotation_make_blur_badge()];
    return vev;
}

static NSView *id_annotation_find_blur_tint(NSVisualEffectView *vev) {
    for (NSView *sub in vev.subviews) {
        if ([sub.identifier isEqualToString:kIDPrivacyTintIdentifier]) {
            return sub;
        }
    }
    return nil;
}

static void id_annotation_parse_privacy_hex(NSString *hex, CGFloat *r, CGFloat *g, CGFloat *b) {
    *r = (CGFloat)0x14 / 255.0;
    *g = (CGFloat)0x1C / 255.0;
    *b = (CGFloat)0x2E / 255.0;
    if (![hex isKindOfClass:[NSString class]]) return;
    NSString *s = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 7 && [s hasPrefix:@"#"]) {
        unsigned int val = 0;
        NSScanner *sc = [NSScanner scannerWithString:[s substringFromIndex:1]];
        if ([sc scanHexInt:&val] && sc.atEnd) {
            *r = ((val >> 16) & 0xFFu) / 255.0;
            *g = ((val >> 8) & 0xFFu) / 255.0;
            *b = (val & 0xFFu) / 255.0;
        }
    }
}

static void id_annotation_apply_blur_style(
    NSVisualEffectView *vev,
    NSString *style,
    NSString *colorHex,
    BOOL isOccluded
) {
    if (!vev) return;
    CGFloat r = 0.0, g = 0.0, b = 0.0;
    id_annotation_parse_privacy_hex(colorHex, &r, &g, &b);
    CGFloat lum = 0.299 * r + 0.587 * g + 0.114 * b;

    NSString *effStyle = [style isKindOfClass:[NSString class]] ? style : @"frosted";
    CGFloat tintAlpha = 0.42;
    if ([effStyle isEqualToString:@"solid"]) {
        vev.state = NSVisualEffectStateInactive;
        tintAlpha = 1.0;
    } else if ([effStyle isEqualToString:@"frosted_light"]) {
        vev.material = NSVisualEffectMaterialLight;
        vev.state = NSVisualEffectStateActive;
        tintAlpha = 0.28;
    } else if ([effStyle isEqualToString:@"frosted_heavy"]) {
        vev.material = NSVisualEffectMaterialFullScreenUI;
        vev.state = NSVisualEffectStateActive;
        tintAlpha = 0.72;
    } else {
        vev.material = NSVisualEffectMaterialHUDWindow;
        vev.state = NSVisualEffectStateActive;
        tintAlpha = 0.42;
    }

    vev.layer.borderWidth = isOccluded ? 0.0 : 1.0;
    NSColor *borderColor = (lum > 0.62)
        ? [NSColor colorWithWhite:0.0 alpha:0.16]
        : [NSColor colorWithWhite:1.0 alpha:0.18];
    vev.layer.borderColor = borderColor.CGColor;

    NSView *tint = id_annotation_find_blur_tint(vev);
    if (tint) {
        tint.layer.backgroundColor = [NSColor colorWithRed:r green:g blue:b alpha:tintAlpha].CGColor;
    }
}

static NSView *id_annotation_find_blur_badge(NSVisualEffectView *vev) {
    for (NSView *sub in vev.subviews) {
        if ([sub.identifier isEqualToString:kIDPrivacyBadgeIdentifier]) {
            return sub;
        }
    }
    return nil;
}

static NSTextField *id_annotation_find_blur_badge_label(NSView *badge) {
    for (NSView *sub in badge.subviews) {
        if ([sub isKindOfClass:[NSTextField class]]
            && [sub.identifier isEqualToString:kIDPrivacyBadgeLabelIdentifier]) {
            return (NSTextField *)sub;
        }
    }
    return nil;
}

static void id_annotation_layout_blur_badge(
    NSVisualEffectView *vev,
    BOOL showBadge,
    NSString *labelText,
    NSRect localBadgeRect
) {
    NSView *badge = id_annotation_find_blur_badge(vev);
    if (!badge) return;
    if (!showBadge || ![labelText isKindOfClass:[NSString class]] || labelText.length == 0) {
        badge.hidden = YES;
        return;
    }
    NSTextField *lbl = id_annotation_find_blur_badge_label(badge);
    if (!lbl) {
        badge.hidden = YES;
        return;
    }
    if (![lbl.stringValue isEqualToString:labelText]) {
        lbl.stringValue = labelText;
    }
    [lbl sizeToFit];

    NSRect b = NSIntersectionRect(localBadgeRect, vev.bounds);
    CGFloat naturalW = ceil(lbl.frame.size.width) + 22.0;
    CGFloat h = ceil(lbl.frame.size.height) + 10.0;
    CGFloat minRequiredW = fmin(naturalW + 12.0, 84.0);
    if (b.size.width < minRequiredW || b.size.height < h + 10.0) {
        badge.hidden = YES;
        return;
    }
    CGFloat w = fmin(naturalW, b.size.width - 16.0);
    CGFloat lblW = fmin(lbl.frame.size.width, fmax(8.0, w - 22.0));
    badge.frame = NSMakeRect(
        floor(b.origin.x + (b.size.width - w) * 0.5),
        floor(b.origin.y + (b.size.height - h) * 0.5),
        w,
        h
    );
    badge.layer.cornerRadius = h * 0.5;
    lbl.frame = NSMakeRect(
        floor((w - lblW) * 0.5),
        floor((h - lbl.frame.size.height) * 0.5),
        lblW,
        lbl.frame.size.height
    );
    badge.hidden = NO;
}

static NSArray<NSValue *> *id_annotation_local_sub_rects(NSRect fullRect, NSArray<NSValue *> *subRects) {
    NSMutableArray<NSValue *> *local = [NSMutableArray arrayWithCapacity:subRects.count];
    CGFloat fw = fullRect.size.width;
    CGFloat fh = fullRect.size.height;
    for (NSValue *val in subRects) {
        NSRect s = [val rectValue];
        CGFloat lx0 = fmax(0.0, floor(s.origin.x - fullRect.origin.x));
        CGFloat ly0 = fmax(0.0, floor(s.origin.y - fullRect.origin.y));
        CGFloat lx1 = fmin(fw, ceil(NSMaxX(s) - fullRect.origin.x));
        CGFloat ly1 = fmin(fh, ceil(NSMaxY(s) - fullRect.origin.y));
        if (lx1 > lx0 && ly1 > ly0) {
            [local addObject:[NSValue valueWithRect:NSMakeRect(lx0, ly0, lx1 - lx0, ly1 - ly0)]];
        }
    }
    return [local copy];
}

static NSString *id_annotation_mask_signature(NSRect fullRect, NSArray<NSValue *> *localRects) {
    NSMutableString *sig = [NSMutableString stringWithFormat:@"%ld,%ld,%ld,%ld",
        (long)lrint(fullRect.origin.x * 2.0),
        (long)lrint(fullRect.origin.y * 2.0),
        (long)lrint(fullRect.size.width * 2.0),
        (long)lrint(fullRect.size.height * 2.0)];
    for (NSValue *val in localRects) {
        NSRect r = [val rectValue];
        [sig appendFormat:@"|%ld,%ld,%ld,%ld",
            (long)lrint(r.origin.x * 2.0),
            (long)lrint(r.origin.y * 2.0),
            (long)lrint(r.size.width * 2.0),
            (long)lrint(r.size.height * 2.0)];
    }
    return [sig copy];
}

static NSImage *id_annotation_make_mask_image(NSSize size, NSArray<NSValue *> *localRects) {
    if (size.width < 1.0 || size.height < 1.0 || localRects.count == 0) return nil;
    NSArray<NSValue *> *rectsCopy = [localRects copy];
    return [NSImage imageWithSize:size
                          flipped:NO
                   drawingHandler:^BOOL(NSRect dstRect) {
        [[NSBezierPath bezierPathWithRoundedRect:dstRect xRadius:10.0 yRadius:10.0] addClip];
        [[NSColor blackColor] setFill];
        NSBezierPath *unionPath = [NSBezierPath bezierPath];
        for (NSValue *val in rectsCopy) {
            [unionPath appendBezierPathWithRect:[val rectValue]];
        }
        [unionPath fill];
        return YES;
    }];
}

static CAShapeLayer *id_annotation_make_shape_mask(NSRect bounds, NSArray<NSValue *> *localRects) {
    CGMutablePathRef path = CGPathCreateMutable();
    if (!path) return nil;
    for (NSValue *val in localRects) {
        CGRect r = NSRectToCGRect([val rectValue]);
        if (r.size.width > 0.0 && r.size.height > 0.0) {
            CGPathAddRect(path, NULL, r);
        }
    }
    CAShapeLayer *mask = [CAShapeLayer layer];
    mask.frame = NSRectToCGRect(bounds);
    mask.fillRule = kCAFillRuleNonZero;
    mask.fillColor = [NSColor blackColor].CGColor;
    mask.path = path;
    CGPathRelease(path);
    return mask;
}

static void id_annotation_sync_blur_mask(
    IDAnnotationPanel *panel,
    NSUInteger idx,
    NSVisualEffectView *vev,
    NSRect fullRect,
    BOOL isOccluded,
    NSArray<NSValue *> *subRects
) {
    NSString *prevKey = (idx < panel.blurMaskKeys.count) ? panel.blurMaskKeys[idx] : @"";
    if (!isOccluded) {
        if (![prevKey isEqualToString:@"full"]) {
            vev.maskImage = nil;
            NSView *tint = id_annotation_find_blur_tint(vev);
            if (tint) tint.layer.mask = nil;
            if (idx < panel.blurMaskKeys.count) {
                panel.blurMaskKeys[idx] = @"full";
            }
        }
        return;
    }

    NSArray<NSValue *> *localRects = id_annotation_local_sub_rects(fullRect, subRects);
    NSString *maskKey = id_annotation_mask_signature(fullRect, localRects);
    if ([prevKey isEqualToString:maskKey]) {
        return;
    }
    vev.maskImage = id_annotation_make_mask_image(vev.bounds.size, localRects);
    NSView *tint = id_annotation_find_blur_tint(vev);
    if (tint) {
        tint.layer.mask = id_annotation_make_shape_mask(vev.bounds, localRects);
    }
    if (idx < panel.blurMaskKeys.count) {
        panel.blurMaskKeys[idx] = maskKey;
    }
}

static BOOL id_annotation_privacy_is_active(IDAnnotationPanel *panel) {
    return panel != nil
        && panel.privacyBlurEnabled
        && (panel.privacyWindowIDs.count > 0 || panel.privacyWindowRules.count > 0);
}

static void id_annotation_clear_blur_views(IDAnnotationPanel *panel) {
    if (panel.blurViews.count == 0) return;
    for (NSVisualEffectView *vev in panel.blurViews) {
        [vev removeFromSuperview];
    }
    [panel.blurViews removeAllObjects];
    [panel.blurMaskKeys removeAllObjects];
    [panel.blurContainerView setNeedsDisplay:YES];
}

static void id_annotation_apply_blur_views(IDAnnotationPanel *panel, NSArray<NSDictionary *> *entries) {
    if (!panel.blurMaskKeys) {
        panel.blurMaskKeys = [NSMutableArray array];
    }
    NSUInteger needed = entries.count;
    while (panel.blurViews.count > needed) {
        NSVisualEffectView *extra = panel.blurViews.lastObject;
        [extra removeFromSuperview];
        [panel.blurViews removeLastObject];
    }
    while (panel.blurMaskKeys.count > needed) {
        [panel.blurMaskKeys removeLastObject];
    }
    for (NSUInteger i = 0; i < needed; i++) {
        NSDictionary *entry = entries[i];
        NSRect r = [entry[@"rect"] rectValue];
        BOOL isOccluded = [entry[@"occluded"] boolValue];
        BOOL showBadge = [entry[@"badge"] boolValue];
        NSString *labelText = [entry[@"label"] isKindOfClass:[NSString class]] ? entry[@"label"] : @"";
        NSArray<NSValue *> *subRects = [entry[@"sub_rects"] isKindOfClass:[NSArray class]] ? entry[@"sub_rects"] : @[];
        NSRect badgeRect = [entry[@"badge_rect"] rectValue];

        NSVisualEffectView *vev = nil;
        if (i < panel.blurViews.count) {
            vev = panel.blurViews[i];
            if (!NSEqualRects(vev.frame, r)) {
                vev.frame = r;
            }
        } else {
            vev = id_annotation_make_blur_view(r);
            [panel.blurContainerView addSubview:vev];
            [panel.blurViews addObject:vev];
            [panel.blurMaskKeys addObject:@""];
        }
        if (panel.blurMaskKeys.count <= i) {
            [panel.blurMaskKeys addObject:@""];
        }

        id_annotation_apply_blur_style(vev, panel.privacyMaskStyle, panel.privacyMaskColor, isOccluded);
        id_annotation_sync_blur_mask(panel, i, vev, r, isOccluded, subRects);

        NSRect localBadgeRect = isOccluded
            ? NSMakeRect(
                badgeRect.origin.x - r.origin.x,
                badgeRect.origin.y - r.origin.y,
                badgeRect.size.width,
                badgeRect.size.height
              )
            : vev.bounds;
        id_annotation_layout_blur_badge(vev, showBadge, labelText, localBadgeRect);
        [vev setNeedsDisplay:YES];
    }
    [panel.blurContainerView setNeedsDisplay:YES];
}

static void id_annotation_refresh_privacy_blur(IDAnnotationPanel *panel) {
    if (!panel) return;
    if (!id_annotation_privacy_is_active(panel)) {
        id_annotation_clear_blur_views(panel);
        return;
    }
    NSArray<NSDictionary *> *rects = id_compute_privacy_blur_rects_for_display(
        panel.displayID,
        panel.privacyWindowIDs,
        panel.privacyWindowRules
    );
    id_annotation_apply_blur_views(panel, rects);
    if (rects.count > 0) {
        [panel orderFrontRegardless];
    }
}

static void id_annotation_sync_privacy_timer(IDAnnotationPanel *panel) {
    if (!panel) return;
    BOOL active = id_annotation_privacy_is_active(panel);
    if (!active) {
        if (panel.privacyTimer) {
            [panel.privacyTimer invalidate];
            panel.privacyTimer = nil;
            panel.privacyTimerInterval = 0.0;
        }
        id_annotation_clear_blur_views(panel);
        return;
    }
    NSTimeInterval wantInterval = panel.lowPowerMode ? 0.35 : 0.12;
    if (panel.privacyTimer && fabs(panel.privacyTimerInterval - wantInterval) < 0.01) {
        return;
    }
    if (panel.privacyTimer) {
        [panel.privacyTimer invalidate];
        panel.privacyTimer = nil;
    }
    panel.privacyTimerInterval = wantInterval;
    __weak IDAnnotationPanel *weakPanel = panel;
    panel.privacyTimer = [NSTimer scheduledTimerWithTimeInterval:wantInterval
                                                         repeats:YES
                                                           block:^(NSTimer * _Nonnull t) {
        IDAnnotationPanel *strongPanel = weakPanel;
        if (!id_annotation_privacy_is_active(strongPanel)) {
            [t invalidate];
            if (strongPanel) {
                strongPanel.privacyTimer = nil;
                strongPanel.privacyTimerInterval = 0.0;
                id_annotation_clear_blur_views(strongPanel);
                id_annotation_hide_panel_if_idle(strongPanel);
            }
            return;
        }
        id_annotation_refresh_privacy_blur(strongPanel);
    }];
}

static void id_annotation_hide_panel_if_idle(NSWindow *win) {
    if (![win isKindOfClass:[IDAnnotationPanel class]]) return;
    IDAnnotationPanel *panel = (IDAnnotationPanel *)win;
    IDAnnotationOverlayView *ov = panel.overlayView;
    BOOL privacyActive = id_annotation_privacy_is_active(panel);
    uint64_t nowMs = id_annotation_unix_ms();
    if (!ov.drawMode
        && ov.strokes.count == 0
        && id_annotation_count_active_ripples(ov.ripples, nowMs, 520ULL) == 0
        && !privacyActive) {
        id_annotation_destroy_panel(@(panel.displayID), panel);
    }
}

// =========================================================================
// Layer 1: Panel Creation, Update, and Lifecycle
// =========================================================================

static NSSet<NSNumber *> *id_annotation_parse_window_id_set(id rawArr) {
    if (![rawArr isKindOfClass:[NSArray class]]) return [NSSet set];
    NSMutableSet<NSNumber *> *set = [NSMutableSet set];
    for (id item in (NSArray *)rawArr) {
        if ([item isKindOfClass:[NSNumber class]]) {
            uint32_t wid = [item unsignedIntValue];
            if (wid > 0u) [set addObject:@(wid)];
        }
    }
    return [set copy];
}

static NSString *id_annotation_parse_mask_label(NSDictionary *obj, NSString *fallback) {
    if (![obj isKindOfClass:[NSDictionary class]]) return fallback;
    id raw = obj[@"privacy_mask_label"];
    if ([raw isKindOfClass:[NSString class]]) {
        return [(NSString *)raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    return fallback;
}

static NSDictionary *id_annotation_parse_one_window_rule(id item, NSCharacterSet *ws) {
    if (![item isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *d = (NSDictionary *)item;
    id rawApp = d[@"app"];
    if (![rawApp isKindOfClass:[NSString class]]) return nil;
    NSString *app = [(NSString *)rawApp stringByTrimmingCharactersInSet:ws];
    if (app.length == 0) return nil;

    NSMutableDictionary *rule = [NSMutableDictionary dictionaryWithCapacity:3];
    rule[@"app"] = app;
    id rawTitle = d[@"title"];
    if ([rawTitle isKindOfClass:[NSString class]]) {
        NSString *title = [(NSString *)rawTitle stringByTrimmingCharactersInSet:ws];
        if (title.length > 0) rule[@"title"] = title;
    }
    id rawLabel = d[@"label"];
    if ([rawLabel isKindOfClass:[NSString class]]) {
        rule[@"label"] = [(NSString *)rawLabel stringByTrimmingCharactersInSet:ws];
    }
    return [rule copy];
}

static NSArray<NSDictionary *> *id_annotation_parse_window_rules(id rawArr) {
    if (![rawArr isKindOfClass:[NSArray class]]) return @[];
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    for (id item in (NSArray *)rawArr) {
        NSDictionary *rule = id_annotation_parse_one_window_rule(item, ws);
        if (rule) [out addObject:rule];
    }
    return [out copy];
}

static IDAnnotationPanel *id_annotation_create_panel(uint32_t displayID, NSRect frame) {
    IDAnnotationPanel *panel = [[IDAnnotationPanel alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    panel.opaque = NO;
    panel.backgroundColor = [NSColor clearColor];
    panel.hasShadow = NO;
    panel.level = NSScreenSaverWindowLevel;
    [panel setSharingType:NSWindowSharingReadOnly];
    panel.collectionBehavior =
        NSWindowCollectionBehaviorCanJoinAllSpaces |
        NSWindowCollectionBehaviorFullScreenAuxiliary |
        NSWindowCollectionBehaviorStationary |
        NSWindowCollectionBehaviorIgnoresCycle;
    panel.hidesOnDeactivate = NO;
    panel.releasedWhenClosed = NO;
    panel.displayID = displayID;
    panel.blurViews = [NSMutableArray array];
    panel.blurMaskKeys = [NSMutableArray array];
    panel.privacyWindowIDs = [NSSet set];
    panel.privacyMaskLabel = @"🔒";
    panel.privacyMaskStyle = @"frosted";
    panel.privacyMaskColor = @"#141C2E";
    panel.privacyWindowRules = @[];

    NSRect bounds = NSMakeRect(0.0, 0.0, frame.size.width, frame.size.height);
    NSView *root = [[NSView alloc] initWithFrame:bounds];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;

    NSView *blurContainer = [[NSView alloc] initWithFrame:bounds];
    blurContainer.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [root addSubview:blurContainer];

    IDAnnotationOverlayView *view = [[IDAnnotationOverlayView alloc] initWithFrame:bounds];
    view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    view.displayID = displayID;
    [root addSubview:view];

    panel.blurContainerView = blurContainer;
    panel.overlayView = view;
    panel.contentView = root;
    id_overlay_configure_8bit_srgb(panel, root);
    id_overlay_configure_8bit_srgb(nil, view);
    return panel;
}

static void id_annotation_destroy_panel(NSNumber *key, IDAnnotationPanel *panel) {
    if (!panel) return;
    IDAnnotationOverlayView *ov = panel.overlayView;
    if (ov) {
        if (ov.animTimer) {
            [ov.animTimer invalidate];
            ov.animTimer = nil;
        }
        ov.strokes = @[];
        ov.ripples = @[];
        ov.drawMode = NO;
        ov.ipadDrawMode = NO;
    }
    panel.privacyBlurEnabled = NO;
    panel.privacyWindowIDs = [NSSet set];
    panel.privacyMaskLabel = @"🔒";
    panel.privacyMaskStyle = @"frosted";
    panel.privacyMaskColor = @"#141C2E";
    panel.privacyWindowRules = @[];
    panel.lowPowerMode = NO;
    id_annotation_sync_privacy_timer(panel);
    panel.ignoresMouseEvents = YES;
    if (panel.isKeyWindow) {
        [panel resignKeyWindow];
    }
    [panel orderOut:nil];
    panel.contentView = nil;
    panel.overlayView = nil;
    panel.blurContainerView = nil;
    [panel close];
    if (key && gAnnotationPanels[key] == panel) {
        [gAnnotationPanels removeObjectForKey:key];
    }
    id_overlay_schedule_idle_reclaim_if_empty();
}

static void id_annotation_apply_exit_hotkey(IDAnnotationOverlayView *view, NSDictionary *obj) {
    id rawVK = obj[@"exit_hotkey_vk"];
    id rawMods = obj[@"exit_hotkey_mods"];
    view.exitHotkeyVK = [rawVK isKindOfClass:[NSNumber class]] ? [rawVK unsignedIntValue] : 53u;
    view.exitHotkeyMods = [rawMods isKindOfClass:[NSNumber class]]
        ? (uint8_t)([rawMods unsignedIntValue] & 0x0Fu)
        : 0u;
    view.exitHotkeyLabel = id_annotation_dict_string(obj, @"exit_hotkey_label", @"Esc");
}

static void id_annotation_sync_panel_focus(IDAnnotationPanel *panel, BOOL drawMode, BOOL prevDraw) {
    if (drawMode) {
        [panel orderFrontRegardless];
        if (!prevDraw) {
            [panel makeKeyWindow];
            [panel makeFirstResponder:panel.overlayView];
            [panel invalidateCursorRectsForView:panel.overlayView];
        }
    } else {
        if (prevDraw) {
            [panel resignKeyWindow];
            [panel invalidateCursorRectsForView:panel.overlayView];
        }
        [panel orderFrontRegardless];
    }
}

static void id_annotation_apply_on_main(uint32_t displayID, NSString *jsonStr) {
    if (!id_annotation_has_gui_session()) return;
    id_annotation_ensure_nsapp();
    if (!gAnnotationPanels) {
        gAnnotationPanels = [NSMutableDictionary dictionary];
    }

    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![obj isKindOfClass:[NSDictionary class]]) return;

    BOOL drawMode = [obj[@"draw_mode"] boolValue];
    NSArray *strokes = [obj[@"strokes"] isKindOfClass:[NSArray class]] ? obj[@"strokes"] : @[];
    NSArray *ripples = [obj[@"ripples"] isKindOfClass:[NSArray class]] ? obj[@"ripples"] : @[];
    BOOL privacyBlurEnabled = [obj[@"privacy_blur_enabled"] boolValue];
    NSSet<NSNumber *> *privacyWindowIDs = id_annotation_parse_window_id_set(obj[@"privacy_window_ids"]);
    NSString *privacyMaskLabel = id_annotation_parse_mask_label(obj, @"🔒");
    NSArray<NSDictionary *> *privacyWindowRules = id_annotation_parse_window_rules(obj[@"privacy_window_rules"]);
    BOOL lowPower = [obj[@"low_power"] boolValue];

    uint64_t nowMs = id_annotation_unix_ms();
    NSUInteger activeRipples = id_annotation_count_active_ripples(ripples, nowMs, 520ULL);
    BOOL privacyActive = privacyBlurEnabled && (privacyWindowIDs.count > 0 || privacyWindowRules.count > 0);

    NSNumber *key = @(displayID);
    IDAnnotationPanel *panel = gAnnotationPanels[key];

    NSRect frame = id_annotation_cocoa_frame_for_display(displayID);
    if (frame.size.width < 64.0 || frame.size.height < 64.0) {
        id_annotation_destroy_panel(key, panel);
        return;
    }

    if (!drawMode && strokes.count == 0 && activeRipples == 0 && !privacyActive) {
        id_annotation_destroy_panel(key, panel);
        return;
    }

    if (!panel) {
        panel = id_annotation_create_panel(displayID, frame);
        gAnnotationPanels[key] = panel;
    } else if (!NSEqualRects(panel.frame, frame)) {
        [panel setFrame:frame display:NO];
    }

    BOOL prevDraw = panel.overlayView.drawMode;
    panel.displayID = displayID;
    panel.overlayView.displayID = displayID;
    panel.overlayView.strokes = strokes;
    panel.overlayView.ripples = ripples;
    panel.overlayView.drawMode = drawMode;
    panel.overlayView.drawColor = id_annotation_dict_string(obj, @"draw_color", @"#C85C5C");
    panel.overlayView.drawLaser = [obj[@"draw_laser"] boolValue];
    panel.overlayView.ipadDrawMode = [obj[@"ipad_draw_mode"] boolValue];
    panel.overlayView.ipadDrawColor = id_annotation_dict_string(obj, @"ipad_draw_color", @"#5286B8");
    id_annotation_apply_exit_hotkey(panel.overlayView, obj);

    panel.privacyBlurEnabled = privacyBlurEnabled;
    panel.privacyWindowIDs = privacyWindowIDs;
    panel.privacyMaskLabel = privacyMaskLabel;
    panel.privacyMaskStyle = id_annotation_dict_string(obj, @"privacy_mask_style", @"frosted");
    panel.privacyMaskColor = id_annotation_dict_string(obj, @"privacy_mask_color", @"#141C2E");
    panel.privacyWindowRules = privacyWindowRules;
    panel.lowPowerMode = lowPower;
    id_annotation_refresh_privacy_blur(panel);
    id_annotation_sync_privacy_timer(panel);

    panel.ignoresMouseEvents = !drawMode;
    [panel.overlayView refreshAnimTimer];
    [panel.overlayView setNeedsDisplay:YES];
    id_annotation_sync_panel_focus(panel, drawMode, prevDraw);
}

int32_t id_macos_annotation_set_host_cb(id_annotation_host_cb_t cb) {
    os_unfair_lock_lock(&gAnnotCbLock);
    gAnnotHostCb = cb;
    os_unfair_lock_unlock(&gAnnotCbLock);
    return 1;
}

void id_macos_annotation_update(uint32_t display_id, const char *json_utf8) {
    @autoreleasepool {
        if (display_id == 0 || !json_utf8) return;
        NSString *jsonStr = [NSString stringWithUTF8String:json_utf8];
        if (!jsonStr) return;
        if ([NSThread isMainThread]) {
            id_annotation_apply_on_main(display_id, jsonStr);
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    id_annotation_apply_on_main(display_id, jsonStr);
                }
            });
        }
    }
}

void id_macos_annotation_clear_all(void) {
    @autoreleasepool {
        void (^work)(void) = ^{
            if (!gAnnotationPanels) return;
            for (NSNumber *k in [gAnnotationPanels allKeys]) {
                id_annotation_destroy_panel(k, gAnnotationPanels[k]);
            }
        };
        if ([NSThread isMainThread]) {
            work();
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    work();
                }
            });
        }
    }
}

// =========================================================================
// Layer 2: Host-Only HUD Overlay (`NSWindowSharingNone`)
// =========================================================================

static void id_host_hud_draw_pill_box(
    CGRect rect,
    CGFloat radius,
    NSColor *fill,
    NSColor *stroke,
    CGFloat lineWidth
) {
    NSBezierPath *pill = [NSBezierPath bezierPathWithRoundedRect:rect xRadius:radius yRadius:radius];
    [fill setFill];
    [pill fill];
    [stroke setStroke];
    pill.lineWidth = lineWidth;
    [pill stroke];
}

static uint64_t id_host_hud_status_card_expires_ms(NSDictionary *card) {
    if (![card isKindOfClass:[NSDictionary class]]) return 0ULL;
    uint64_t exp = id_annotation_dict_u64(card, @"expires_ms");
    if (exp > 0ULL) return exp;
    uint64_t tsMs = id_annotation_dict_u64(card, @"ts_ms");
    if (tsMs == 0ULL) return 0ULL;
    uint64_t durMs = id_annotation_dict_u64(card, @"duration_ms");
    return tsMs + (durMs > 0ULL ? durMs : 3500ULL);
}

static NSArray<NSString *> *id_host_hud_status_card_lines(NSDictionary *card) {
    if (![card isKindOfClass:[NSDictionary class]]) return @[];
    id rawLines = card[@"lines"];
    if (![rawLines isKindOfClass:[NSArray class]]) return @[];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (id item in (NSArray *)rawLines) {
        if ([item isKindOfClass:[NSString class]] && [(NSString *)item length] > 0) {
            [out addObject:(NSString *)item];
            if (out.count >= 8) break;
        }
    }
    return out;
}

static CGFloat id_host_hud_measure_max_width(
    NSString *title,
    NSDictionary *titleAttrs,
    NSArray<NSString *> *lines,
    NSDictionary *lineAttrs
) {
    CGFloat maxW = title.length > 0 ? ceil([title sizeWithAttributes:titleAttrs].width) : 0.0;
    for (NSString *line in lines) {
        CGFloat lw = ceil([line sizeWithAttributes:lineAttrs].width);
        if (lw > maxW) maxW = lw;
    }
    return maxW;
}

static void id_host_hud_draw_status_card(NSDictionary *card, CGFloat w, uint64_t nowMs) {
    if (![card isKindOfClass:[NSDictionary class]]) return;
    uint64_t expiresMs = id_host_hud_status_card_expires_ms(card);
    CGFloat alpha = id_annotation_fade_alpha(nowMs, expiresMs, 350ULL);
    if (alpha <= 0.001) return;

    NSString *title = id_annotation_dict_string(card, @"title", @"");
    NSArray<NSString *> *lines = id_host_hud_status_card_lines(card);
    if (title.length == 0 && lines.count == 0) return;

    NSMutableParagraphStyle *para = [[NSMutableParagraphStyle alloc] init];
    para.alignment = (lines.count == 0) ? NSTextAlignmentCenter : NSTextAlignmentLeft;
    para.lineBreakMode = NSLineBreakByTruncatingTail;

    NSDictionary *titleAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:13.5 weight:NSFontWeightBold],
        NSForegroundColorAttributeName: [NSColor colorWithWhite:1.0 alpha:0.98 * alpha],
        NSParagraphStyleAttributeName: para,
    };
    NSDictionary *lineAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: [NSColor colorWithRed:0.84 green:0.89 blue:0.96 alpha:0.94 * alpha],
        NSParagraphStyleAttributeName: para,
    };

    CGFloat padX = 18.0;
    CGFloat padY = 13.0;
    CGFloat titleH = title.length > 0 ? 20.0 : 0.0;
    CGFloat dividerGap = (title.length > 0 && lines.count > 0) ? 9.0 : 0.0;
    CGFloat lineStride = 20.0;
    CGFloat linesH = lines.count > 0 ? (CGFloat)lines.count * lineStride : 0.0;

    CGFloat maxTextW = id_host_hud_measure_max_width(title, titleAttrs, lines, lineAttrs);
    CGFloat maxAllowedW = fmax(80.0, fmin(480.0, w - 48.0));
    CGFloat cardW = fmin(maxAllowedW, fmax(220.0, maxTextW + padX * 2.0));
    CGFloat cardH = padY * 2.0 + titleH + dividerGap + linesH;
    CGRect rect = CGRectMake(floor((w - cardW) * 0.5), 48.0, cardW, cardH);

    id_host_hud_draw_pill_box(
        rect,
        14.0,
        [NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.90 * alpha],
        [NSColor colorWithWhite:1.0 alpha:0.22 * alpha],
        1.25
    );

    CGFloat curY = rect.origin.y + padY;
    CGFloat contentW = cardW - padX * 2.0;
    if (title.length > 0) {
        [title drawInRect:CGRectMake(rect.origin.x + padX, curY, contentW, titleH)
           withAttributes:titleAttrs];
        curY += titleH;
        if (lines.count > 0) {
            CGFloat divY = curY + 4.0;
            NSBezierPath *div = [NSBezierPath bezierPath];
            [div moveToPoint:NSMakePoint(rect.origin.x + padX, divY)];
            [div lineToPoint:NSMakePoint(rect.origin.x + cardW - padX, divY)];
            [[NSColor colorWithWhite:1.0 alpha:0.14 * alpha] setStroke];
            div.lineWidth = 1.0;
            [div stroke];
            curY += dividerGap;
        }
    }
    for (NSString *line in lines) {
        [line drawInRect:CGRectMake(rect.origin.x + padX, curY, contentW, lineStride)
          withAttributes:lineAttrs];
        curY += lineStride;
    }
}

static CGRect id_host_hud_security_alert_card_rect(NSDictionary *card, CGFloat w) {
    NSString *title = id_annotation_dict_string(card, @"title", @"");
    NSArray<NSString *> *lines = id_host_hud_status_card_lines(card);
    NSDictionary *titleAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:15.0 weight:NSFontWeightBold],
    };
    NSDictionary *lineAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold],
    };
    CGFloat padX = 20.0;
    CGFloat padY = 14.0;
    CGFloat titleH = title.length > 0 ? 22.0 : 0.0;
    CGFloat dividerGap = (title.length > 0 && lines.count > 0) ? 9.0 : 0.0;
    CGFloat lineStride = 20.0;
    CGFloat linesH = (CGFloat)lines.count * lineStride;

    CGFloat maxTextW = id_host_hud_measure_max_width(title, titleAttrs, lines, lineAttrs);
    CGFloat maxAllowedW = fmax(80.0, fmin(520.0, w - 48.0));
    CGFloat cardW = fmin(maxAllowedW, fmax(280.0, maxTextW + padX * 2.0 + 22.0));
    CGFloat cardH = padY * 2.0 + titleH + dividerGap + linesH;
    return CGRectMake(floor((w - cardW) * 0.5), 48.0, cardW, cardH);
}

static void id_host_hud_draw_security_alert(NSDictionary *card, CGFloat w, uint64_t nowMs) {
    if (![card isKindOfClass:[NSDictionary class]]) return;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_host_hud_status_card_expires_ms(card), 350ULL);
    if (alpha <= 0.001) return;

    NSString *title = id_annotation_dict_string(card, @"title", @"");
    NSArray<NSString *> *lines = id_host_hud_status_card_lines(card);
    CGRect rect = id_host_hud_security_alert_card_rect(card, w);
    double pulse = 0.78 + 0.22 * fabs(sin((double)nowMs / 320.0));

    id_host_hud_draw_pill_box(
        rect,
        14.0,
        [NSColor colorWithRed:0.20 green:0.04 blue:0.06 alpha:0.94 * alpha],
        [NSColor colorWithRed:1.0 green:0.34 blue:0.26 alpha:pulse * alpha],
        2.0
    );

    CGFloat padX = 20.0;
    CGFloat curY = rect.origin.y + 14.0;
    CGFloat textX = rect.origin.x + padX + (title.length > 0 ? 24.0 : 0.0);
    CGFloat contentW = rect.size.width - padX * 2.0 - (title.length > 0 ? 24.0 : 0.0);
    if (title.length > 0) {
        CGFloat triY = curY + 3.0;
        NSBezierPath *tri = [NSBezierPath bezierPath];
        [tri moveToPoint:NSMakePoint(rect.origin.x + padX + 9.0, triY)];
        [tri lineToPoint:NSMakePoint(rect.origin.x + padX + 18.0, triY + 17.0)];
        [tri lineToPoint:NSMakePoint(rect.origin.x + padX, triY + 17.0)];
        [tri closePath];
        [[NSColor colorWithRed:1.0 green:0.72 blue:0.28 alpha:0.98 * alpha] setFill];
        [tri fill];
        [[NSColor colorWithRed:0.20 green:0.04 blue:0.06 alpha:alpha] setStroke];
        tri.lineWidth = 2.2;
        [tri stroke];

        NSDictionary *titleAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:15.0 weight:NSFontWeightBold],
            NSForegroundColorAttributeName: [NSColor colorWithRed:1.0 green:0.90 blue:0.86 alpha:alpha],
        };
        [title drawInRect:CGRectMake(textX, curY, contentW, 22.0) withAttributes:titleAttrs];
        curY += 22.0;
        if (lines.count > 0) {
            curY += 9.0;
        }
    }

    NSDictionary *lineAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName: [NSColor colorWithRed:1.0 green:0.84 blue:0.80 alpha:0.96 * alpha],
    };
    CGFloat lineX = rect.origin.x + padX;
    for (NSString *line in lines) {
        [line drawInRect:CGRectMake(lineX, curY, rect.size.width - padX * 2.0, 20.0)
          withAttributes:lineAttrs];
        curY += 20.0;
    }
}

static NSColor *id_host_hud_osd_border_color(NSString *kind, CGFloat alpha) {
    if ([kind isEqualToString:@"ok"]) {
        return [NSColor colorWithRed:0.24 green:0.82 blue:0.54 alpha:0.94 * alpha];
    }
    if ([kind isEqualToString:@"warn"]) {
        return [NSColor colorWithRed:0.96 green:0.66 blue:0.22 alpha:0.94 * alpha];
    }
    return [NSColor colorWithRed:0.38 green:0.68 blue:0.96 alpha:0.94 * alpha];
}

static void id_host_hud_draw_osd(NSDictionary *osd, CGFloat w, CGFloat h, uint64_t nowMs) {
    NSString *text = id_annotation_dict_string(osd, @"text", nil);
    if (!text) return;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_annotation_dict_u64(osd, @"expires_ms"), 250ULL);
    if (alpha <= 0.001) return;

    NSString *kind = id_annotation_dict_string(osd, @"kind", @"info");
    NSMutableParagraphStyle *center = [[NSMutableParagraphStyle alloc] init];
    center.alignment = NSTextAlignmentCenter;
    center.lineBreakMode = NSLineBreakByTruncatingTail;
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:13.5 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName: [NSColor colorWithWhite:1.0 alpha:alpha],
        NSParagraphStyleAttributeName: center,
    };
    NSSize textSz = [text sizeWithAttributes:attrs];
    CGFloat pillW = fmax(64.0, fmin(w - 48.0, textSz.width + 32.0));
    CGFloat pillH = 34.0;
    CGRect rect = CGRectMake((w - pillW) * 0.5, fmax(24.0, h - 96.0), pillW, pillH);

    id_host_hud_draw_pill_box(
        rect,
        17.0,
        [NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.88 * alpha],
        id_host_hud_osd_border_color(kind, alpha),
        1.5
    );
    CGRect textRect = CGRectMake(
        rect.origin.x + 14.0,
        rect.origin.y + (pillH - textSz.height) * 0.5,
        pillW - 28.0,
        textSz.height + 2.0
    );
    [text drawInRect:textRect withAttributes:attrs];
}

static void id_host_hud_draw_identify(NSDictionary *ident, CGFloat w, CGFloat h, uint64_t nowMs) {
    if (![ident isKindOfClass:[NSDictionary class]]) return;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_annotation_dict_u64(ident, @"expires_ms"), 250ULL);
    if (alpha <= 0.001) return;

    int number = [ident[@"number"] isKindOfClass:[NSNumber class]] ? [ident[@"number"] intValue] : 1;
    NSString *numStr = [NSString stringWithFormat:@"%d", number];
    NSString *label = id_annotation_dict_string(ident, @"label", @"");
    NSString *detail = id_annotation_dict_string(ident, @"detail", @"");

    CGFloat cardW = 280.0;
    CGFloat cardH = 140.0;
    CGRect card = CGRectMake((w - cardW) * 0.5, (h - cardH) * 0.5, cardW, cardH);

    id_host_hud_draw_pill_box(
        card,
        18.0,
        [NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.90 * alpha],
        [NSColor colorWithWhite:1.0 alpha:0.24 * alpha],
        1.5
    );

    NSMutableParagraphStyle *center = [[NSMutableParagraphStyle alloc] init];
    center.alignment = NSTextAlignmentCenter;
    center.lineBreakMode = NSLineBreakByTruncatingTail;

    NSDictionary *numAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:52.0 weight:NSFontWeightBold],
        NSForegroundColorAttributeName: [NSColor colorWithWhite:1.0 alpha:alpha],
        NSParagraphStyleAttributeName: center,
    };
    [numStr drawInRect:CGRectMake(card.origin.x + 12.0, card.origin.y + 12.0, cardW - 24.0, 62.0)
        withAttributes:numAttrs];

    if (label.length > 0) {
        NSDictionary *lblAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:15.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: [NSColor colorWithWhite:1.0 alpha:0.96 * alpha],
            NSParagraphStyleAttributeName: center,
        };
        [label drawInRect:CGRectMake(card.origin.x + 16.0, card.origin.y + 80.0, cardW - 32.0, 22.0)
           withAttributes:lblAttrs];
    }

    if (detail.length > 0) {
        NSDictionary *detAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: [NSColor colorWithRed:0.76 green:0.82 blue:0.90 alpha:0.90 * alpha],
            NSParagraphStyleAttributeName: center,
        };
        [detail drawInRect:CGRectMake(card.origin.x + 16.0, card.origin.y + 106.0, cardW - 32.0, 18.0)
            withAttributes:detAttrs];
    }
}

static CGRect id_host_hud_status_card_rect(NSDictionary *card, CGFloat w, uint64_t nowMs) {
    if (![card isKindOfClass:[NSDictionary class]]) return CGRectNull;
    uint64_t expiresMs = id_host_hud_status_card_expires_ms(card);
    CGFloat alpha = id_annotation_fade_alpha(nowMs, expiresMs, 350ULL);
    if (alpha <= 0.001) return CGRectNull;

    NSString *title = id_annotation_dict_string(card, @"title", @"");
    NSArray<NSString *> *lines = id_host_hud_status_card_lines(card);
    if (title.length == 0 && lines.count == 0) return CGRectNull;

    NSDictionary *titleAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:13.5 weight:NSFontWeightBold],
    };
    NSDictionary *lineAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium],
    };
    CGFloat padX = 18.0;
    CGFloat padY = 13.0;
    CGFloat titleH = title.length > 0 ? 20.0 : 0.0;
    CGFloat dividerGap = (title.length > 0 && lines.count > 0) ? 9.0 : 0.0;
    CGFloat lineStride = 20.0;
    CGFloat linesH = lines.count > 0 ? (CGFloat)lines.count * lineStride : 0.0;

    CGFloat maxTextW = id_host_hud_measure_max_width(title, titleAttrs, lines, lineAttrs);
    CGFloat maxAllowedW = fmax(80.0, fmin(480.0, w - 48.0));
    CGFloat cardW = fmin(maxAllowedW, fmax(220.0, maxTextW + padX * 2.0));
    CGFloat cardH = padY * 2.0 + titleH + dividerGap + linesH;
    return CGRectMake(floor((w - cardW) * 0.5), 48.0, cardW, cardH);
}

static CGRect id_host_hud_security_alert_rect(NSDictionary *card, CGFloat w, uint64_t nowMs) {
    if (![card isKindOfClass:[NSDictionary class]]) return CGRectNull;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_host_hud_status_card_expires_ms(card), 350ULL);
    if (alpha <= 0.001) return CGRectNull;
    return id_host_hud_security_alert_card_rect(card, w);
}

static CGRect id_host_hud_osd_rect(NSDictionary *osd, CGFloat w, CGFloat h, uint64_t nowMs) {
    NSString *text = id_annotation_dict_string(osd, @"text", nil);
    if (!text) return CGRectNull;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_annotation_dict_u64(osd, @"expires_ms"), 250ULL);
    if (alpha <= 0.001) return CGRectNull;
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:13.5 weight:NSFontWeightSemibold],
    };
    NSSize textSz = [text sizeWithAttributes:attrs];
    CGFloat pillW = fmax(64.0, fmin(w - 48.0, textSz.width + 32.0));
    CGFloat pillH = 34.0;
    return CGRectMake((w - pillW) * 0.5, fmax(24.0, h - 96.0), pillW, pillH);
}

static CGRect id_host_hud_identify_rect(NSDictionary *ident, CGFloat w, CGFloat h, uint64_t nowMs) {
    if (![ident isKindOfClass:[NSDictionary class]]) return CGRectNull;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_annotation_dict_u64(ident, @"expires_ms"), 250ULL);
    if (alpha <= 0.001) return CGRectNull;
    return CGRectMake((w - 280.0) * 0.5, (h - 140.0) * 0.5, 280.0, 140.0);
}

static uint64_t id_host_hud_qr_card_expires_ms(NSDictionary *card) {
    if (![card isKindOfClass:[NSDictionary class]]) return 0ULL;
    uint64_t exp = id_annotation_dict_u64(card, @"expires_ms");
    if (exp > 0ULL) return exp;
    uint64_t tsMs = id_annotation_dict_u64(card, @"ts_ms");
    if (tsMs == 0ULL) return 0ULL;
    uint64_t durMs = id_annotation_dict_u64(card, @"duration_ms");
    return tsMs + (durMs > 0ULL ? durMs : 20000ULL);
}

static CGRect id_host_hud_qr_card_rect(NSDictionary *card, CGFloat w, CGFloat h, uint64_t nowMs) {
    if (![card isKindOfClass:[NSDictionary class]]) return CGRectNull;
    uint64_t expiresMs = id_host_hud_qr_card_expires_ms(card);
    CGFloat alpha = id_annotation_fade_alpha(nowMs, expiresMs, 350ULL);
    if (alpha <= 0.001) return CGRectNull;
    NSUInteger size = [card[@"size"] isKindOfClass:[NSNumber class]]
        ? [card[@"size"] unsignedIntegerValue]
        : 0u;
    NSString *modules = id_annotation_dict_string(card, @"modules", nil);
    if (size < 17u || !modules || modules.length < size * size) return CGRectNull;

    CGFloat cardW = fmin(308.0, fmax(220.0, w - 48.0));
    CGFloat cardH = fmin(346.0, fmax(240.0, h - 48.0));
    return CGRectMake(floor((w - cardW) * 0.5), floor((h - cardH) * 0.5), cardW, cardH);
}

static void id_host_hud_draw_qr_modules(
    CGContextRef ctx,
    NSString *modules,
    NSUInteger size,
    CGRect boxRect,
    CGFloat alpha
) {
    CGFloat pad = 12.0;
    CGFloat avail = fmax(24.0, fmin(boxRect.size.width, boxRect.size.height) - pad * 2.0);
    CGFloat cell = floor(avail / (CGFloat)size);
    if (cell < 1.0) cell = avail / (CGFloat)size;
    CGFloat gridPx = cell * (CGFloat)size;
    CGFloat ox = boxRect.origin.x + floor((boxRect.size.width - gridPx) * 0.5);
    CGFloat oy = boxRect.origin.y + floor((boxRect.size.height - gridPx) * 0.5);

    CGContextSaveGState(ctx);
    CGContextSetShouldAntialias(ctx, false);
    CGContextSetRGBFillColor(ctx, 0.0, 0.0, 0.0, alpha);
    const char *bytes = modules.UTF8String;
    if (bytes) {
        for (NSUInteger y = 0; y < size; y++) {
            NSUInteger rowOff = y * size;
            for (NSUInteger x = 0; x < size; x++) {
                if (bytes[rowOff + x] == '1') {
                    CGContextFillRect(ctx, CGRectMake(ox + (CGFloat)x * cell, oy + (CGFloat)y * cell, cell, cell));
                }
            }
        }
    }
    CGContextRestoreGState(ctx);
}

static void id_host_hud_draw_qr_card(
    CGContextRef ctx,
    NSDictionary *card,
    CGFloat w,
    CGFloat h,
    uint64_t nowMs
) {
    CGRect rect = id_host_hud_qr_card_rect(card, w, h, nowMs);
    if (CGRectIsNull(rect)) return;
    CGFloat alpha = id_annotation_fade_alpha(nowMs, id_host_hud_qr_card_expires_ms(card), 350ULL);
    if (alpha <= 0.001) return;

    NSUInteger size = [card[@"size"] unsignedIntegerValue];
    NSString *modules = id_annotation_dict_string(card, @"modules", @"");
    NSString *title = id_annotation_dict_string(card, @"title", @"网页副屏扫码连接");
    NSString *url = id_annotation_dict_string(card, @"url", @"");
    NSString *token = id_annotation_dict_string(card, @"token", @"");
    NSString *subtitle = id_annotation_dict_string(card, @"subtitle", @"再次按快捷键可关闭");

    id_host_hud_draw_pill_box(
        rect,
        16.0,
        [NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.93 * alpha],
        [NSColor colorWithWhite:1.0 alpha:0.24 * alpha],
        1.25
    );

    NSMutableParagraphStyle *center = [[NSMutableParagraphStyle alloc] init];
    center.alignment = NSTextAlignmentCenter;
    center.lineBreakMode = NSLineBreakByTruncatingMiddle;

    NSDictionary *titleAttrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:14.0 weight:NSFontWeightBold],
        NSForegroundColorAttributeName: [NSColor colorWithWhite:1.0 alpha:0.98 * alpha],
        NSParagraphStyleAttributeName: center,
    };
    [title drawInRect:CGRectMake(rect.origin.x + 14.0, rect.origin.y + 14.0, rect.size.width - 28.0, 22.0)
       withAttributes:titleAttrs];

    CGFloat qrBoxSize = fmin(208.0, fmin(rect.size.width - 48.0, rect.size.height - 126.0));
    CGRect qrBox = CGRectMake(
        rect.origin.x + floor((rect.size.width - qrBoxSize) * 0.5),
        rect.origin.y + 44.0,
        qrBoxSize,
        qrBoxSize
    );
    NSBezierPath *whiteBg = [NSBezierPath bezierPathWithRoundedRect:qrBox xRadius:10.0 yRadius:10.0];
    [[NSColor colorWithWhite:1.0 alpha:alpha] setFill];
    [whiteBg fill];
    id_host_hud_draw_qr_modules(ctx, modules, size, qrBox, alpha);

    CGFloat textY = CGRectGetMaxY(qrBox) + 12.0;
    if (url.length > 0) {
        NSDictionary *urlAttrs = @{
            NSFontAttributeName: [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightMedium],
            NSForegroundColorAttributeName: [NSColor colorWithRed:0.86 green:0.92 blue:1.0 alpha:0.95 * alpha],
            NSParagraphStyleAttributeName: center,
        };
        [url drawInRect:CGRectMake(rect.origin.x + 14.0, textY, rect.size.width - 28.0, 18.0)
         withAttributes:urlAttrs];
        textY += 20.0;
    }
    if (token.length > 0) {
        NSString *tokLine = [NSString stringWithFormat:@"口令：%@", token];
        NSDictionary *tokAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: [NSColor colorWithRed:0.55 green:0.92 blue:0.75 alpha:0.96 * alpha],
            NSParagraphStyleAttributeName: center,
        };
        [tokLine drawInRect:CGRectMake(rect.origin.x + 14.0, textY, rect.size.width - 28.0, 18.0)
             withAttributes:tokAttrs];
        textY += 20.0;
    }
    if (subtitle.length > 0) {
        NSDictionary *subAttrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:11.0 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: [NSColor colorWithWhite:0.78 alpha:0.90 * alpha],
            NSParagraphStyleAttributeName: center,
        };
        [subtitle drawInRect:CGRectMake(rect.origin.x + 14.0, textY, rect.size.width - 28.0, 16.0)
              withAttributes:subAttrs];
    }
}

static CGRect id_host_hud_union_rect(CGRect acc, CGRect next) {
    if (CGRectIsNull(next) || next.size.width <= 0.0 || next.size.height <= 0.0) return acc;
    if (CGRectIsNull(acc)) return next;
    return CGRectUnion(acc, next);
}

static CGRect id_host_hud_content_bounds_flipped(
    NSDictionary *statusCard,
    NSDictionary *securityAlert,
    NSDictionary *qrCard,
    NSDictionary *osd,
    NSDictionary *identify,
    CGSize screenSize,
    uint64_t nowMs
) {
    CGFloat w = screenSize.width;
    CGFloat h = screenSize.height;
    CGRect bounds = CGRectNull;
    bounds = id_host_hud_union_rect(bounds, id_host_hud_status_card_rect(statusCard, w, nowMs));
    bounds = id_host_hud_union_rect(bounds, id_host_hud_security_alert_rect(securityAlert, w, nowMs));
    bounds = id_host_hud_union_rect(bounds, id_host_hud_qr_card_rect(qrCard, w, h, nowMs));
    bounds = id_host_hud_union_rect(bounds, id_host_hud_osd_rect(osd, w, h, nowMs));
    bounds = id_host_hud_union_rect(bounds, id_host_hud_identify_rect(identify, w, h, nowMs));
    if (CGRectIsNull(bounds)) return CGRectNull;

    CGRect padded = CGRectInset(bounds, -8.0, -8.0);
    CGRect clipped = CGRectIntersection(padded, CGRectMake(0.0, 0.0, w, h));
    if (CGRectIsNull(clipped) || clipped.size.width < 2.0 || clipped.size.height < 2.0) {
        return CGRectNull;
    }
    return CGRectIntegral(clipped);
}

static NSRect id_host_hud_cocoa_panel_frame(NSRect screenFrame, CGRect flippedBounds) {
    return NSMakeRect(
        screenFrame.origin.x + flippedBounds.origin.x,
        screenFrame.origin.y + (screenFrame.size.height - flippedBounds.origin.y - flippedBounds.size.height),
        flippedBounds.size.width,
        flippedBounds.size.height
    );
}

static void id_host_hud_destroy_panel(NSNumber *key, IDHostHudPanel *panel);

@interface IDHostHudView : NSView
@property (nonatomic, copy) NSDictionary *statusCard;
@property (nonatomic, copy) NSDictionary *securityAlert;
@property (nonatomic, copy) NSDictionary *qrCard;
@property (nonatomic, copy) NSDictionary *osd;
@property (nonatomic, copy) NSDictionary *identify;
@property (nonatomic, assign) CGSize displaySize;
@property (nonatomic, assign) CGPoint contentOrigin;
@property (nonatomic, strong) NSTimer *hudTimer;
- (BOOL)hasActiveTimedContentAt:(uint64_t)nowMs;
- (BOOL)hasAnyVisibleContentAt:(uint64_t)nowMs;
- (void)refreshHudTimer;
@end

@interface IDHostHudPanel : NSPanel
@property (nonatomic, assign) uint32_t displayID;
@property (nonatomic, strong) IDHostHudView *hudView;
@end

@implementation IDHostHudView

- (BOOL)isFlipped {
    return YES;
}

- (CALayer *)makeBackingLayer {
    CALayer *layer = [super makeBackingLayer];
    if (@available(macOS 10.12, *)) {
        layer.contentsFormat = kCAContentsFormatRGBA8Uint;
    }
    layer.opaque = NO;
    return layer;
}

- (BOOL)hasActiveTimedContentAt:(uint64_t)nowMs {
    BOOL osdActive = id_annotation_dict_string(self.osd, @"text", nil) != nil
        && id_annotation_dict_u64(self.osd, @"expires_ms") > nowMs;
    BOOL identActive = [self.identify isKindOfClass:[NSDictionary class]]
        && id_annotation_dict_u64(self.identify, @"expires_ms") > nowMs;
    BOOL cardActive = id_host_hud_status_card_expires_ms(self.statusCard) > nowMs;
    BOOL alertActive = id_host_hud_status_card_expires_ms(self.securityAlert) > nowMs;
    BOOL qrActive = id_host_hud_qr_card_expires_ms(self.qrCard) > nowMs;
    return osdActive || identActive || cardActive || alertActive || qrActive;
}

- (BOOL)hasAnyVisibleContentAt:(uint64_t)nowMs {
    return [self hasActiveTimedContentAt:nowMs];
}

- (void)refreshHudTimer {
    uint64_t nowMs = id_annotation_unix_ms();
    if ([self hasActiveTimedContentAt:nowMs]) {
        if (!self.hudTimer) {
            __weak typeof(self) weakSelf = self;
            self.hudTimer = [NSTimer scheduledTimerWithTimeInterval:(1.0 / 30.0)
                                                            repeats:YES
                                                              block:^(NSTimer * _Nonnull t) {
                IDHostHudView *strongSelf = weakSelf;
                if (!strongSelf) {
                    [t invalidate];
                    return;
                }
                [strongSelf setNeedsDisplay:YES];
                [strongSelf refreshHudTimer];
            }];
        }
        return;
    }
    if (self.hudTimer) {
        [self.hudTimer invalidate];
        self.hudTimer = nil;
    }
    NSWindow *win = self.window;
    if (![win isKindOfClass:[IDHostHudPanel class]]) return;
    IDHostHudPanel *panel = (IDHostHudPanel *)win;
    // No persistent watching/sharing pill remains: once every transient card expires,
    // destroy the panel outright so no idle IOSurface backing store is retained.
    id_host_hud_destroy_panel(@(panel.displayID), panel);
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    CGContextRef ctx = [[NSGraphicsContext currentContext] CGContext];
    if (!ctx) return;

    CGContextClearRect(ctx, self.bounds);
    CGFloat w = self.displaySize.width > 1.0 ? self.displaySize.width : self.bounds.size.width;
    CGFloat h = self.displaySize.height > 1.0 ? self.displaySize.height : self.bounds.size.height;
    if (w < 2.0 || h < 2.0) return;

    uint64_t nowMs = id_annotation_unix_ms();
    CGContextSaveGState(ctx);
    CGContextTranslateCTM(ctx, -self.contentOrigin.x, -self.contentOrigin.y);
    if (self.statusCard) {
        id_host_hud_draw_status_card(self.statusCard, w, nowMs);
    }
    if (self.securityAlert) {
        id_host_hud_draw_security_alert(self.securityAlert, w, nowMs);
    }
    if (self.qrCard) {
        id_host_hud_draw_qr_card(ctx, self.qrCard, w, h, nowMs);
    }
    if (self.osd) {
        id_host_hud_draw_osd(self.osd, w, h, nowMs);
    }
    if (self.identify) {
        id_host_hud_draw_identify(self.identify, w, h, nowMs);
    }
    CGContextRestoreGState(ctx);
}

@end

@implementation IDHostHudPanel
- (BOOL)canBecomeKeyWindow {
    return NO;
}
- (BOOL)canBecomeMainWindow {
    return NO;
}
@end

static IDHostHudPanel *id_host_hud_create_panel(uint32_t displayID, NSRect frame) {
    IDHostHudPanel *panel = [[IDHostHudPanel alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    panel.opaque = NO;
    panel.backgroundColor = [NSColor clearColor];
    panel.hasShadow = NO;
    panel.ignoresMouseEvents = YES;
    panel.level = NSScreenSaverWindowLevel + 1;
    [panel setSharingType:NSWindowSharingNone];
    panel.collectionBehavior =
        NSWindowCollectionBehaviorCanJoinAllSpaces |
        NSWindowCollectionBehaviorFullScreenAuxiliary |
        NSWindowCollectionBehaviorStationary |
        NSWindowCollectionBehaviorIgnoresCycle;
    panel.hidesOnDeactivate = NO;
    panel.releasedWhenClosed = NO;
    panel.displayID = displayID;

    IDHostHudView *view = [[IDHostHudView alloc] initWithFrame:NSMakeRect(0.0, 0.0, frame.size.width, frame.size.height)];
    view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    panel.hudView = view;
    panel.contentView = view;
    id_overlay_configure_8bit_srgb(panel, view);
    return panel;
}

static void id_host_hud_destroy_panel(NSNumber *key, IDHostHudPanel *panel) {
    if (!panel) return;
    IDHostHudView *hv = panel.hudView;
    if (hv) {
        if (hv.hudTimer) {
            [hv.hudTimer invalidate];
            hv.hudTimer = nil;
        }
        hv.statusCard = nil;
        hv.securityAlert = nil;
        hv.qrCard = nil;
        hv.osd = nil;
        hv.identify = nil;
    }
    [panel orderOut:nil];
    panel.contentView = nil;
    panel.hudView = nil;
    [panel close];
    if (key && gHostHudPanels[key] == panel) {
        [gHostHudPanels removeObjectForKey:key];
    }
    id_overlay_schedule_idle_reclaim_if_empty();
}

static NSDictionary *id_host_hud_opt_dict(NSDictionary *obj, NSString *key) {
    id raw = obj[key];
    return [raw isKindOfClass:[NSDictionary class]] ? (NSDictionary *)raw : nil;
}

static NSDictionary *id_host_hud_valid_text_dict(NSDictionary *obj, NSString *key) {
    NSDictionary *d = id_host_hud_opt_dict(obj, key);
    return id_annotation_dict_string(d, @"text", nil) ? d : nil;
}

static NSDictionary *id_host_hud_valid_timed_dict(
    NSDictionary *obj,
    NSString *key,
    BOOL requireText,
    uint64_t nowMs
) {
    NSDictionary *d = requireText
        ? id_host_hud_valid_text_dict(obj, key)
        : id_host_hud_opt_dict(obj, key);
    if (!d || id_annotation_dict_u64(d, @"expires_ms") <= nowMs) return nil;
    return d;
}

static NSDictionary *id_host_hud_valid_card_for_key(
    NSDictionary *obj,
    NSString *key,
    uint64_t nowMs
) {
    NSDictionary *card = id_host_hud_opt_dict(obj, key);
    if (!card || id_host_hud_status_card_expires_ms(card) <= nowMs) return nil;
    NSString *title = id_annotation_dict_string(card, @"title", nil);
    NSArray<NSString *> *lines = id_host_hud_status_card_lines(card);
    return (title || lines.count > 0) ? card : nil;
}

static NSDictionary *id_host_hud_valid_qr_card(NSDictionary *obj, uint64_t nowMs) {
    NSDictionary *card = id_host_hud_opt_dict(obj, @"qr_card");
    if (!card || id_host_hud_qr_card_expires_ms(card) <= nowMs) return nil;
    NSUInteger size = [card[@"size"] isKindOfClass:[NSNumber class]]
        ? [card[@"size"] unsignedIntegerValue]
        : 0u;
    NSString *modules = id_annotation_dict_string(card, @"modules", nil);
    return (size >= 17u && modules && modules.length >= size * size) ? card : nil;
}

static void id_host_hud_apply_on_main(uint32_t displayID, NSString *jsonStr) {
    if (!id_annotation_has_gui_session()) return;
    id_annotation_ensure_nsapp();
    if (!gHostHudPanels) {
        gHostHudPanels = [NSMutableDictionary dictionary];
    }

    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![obj isKindOfClass:[NSDictionary class]]) return;

    uint64_t nowMs = id_annotation_unix_ms();
    NSDictionary *statusCard = id_host_hud_valid_card_for_key(obj, @"status_card", nowMs);
    NSDictionary *securityAlert = id_host_hud_valid_card_for_key(obj, @"security_alert", nowMs);
    NSDictionary *qrCard = id_host_hud_valid_qr_card(obj, nowMs);
    NSDictionary *osd = id_host_hud_valid_timed_dict(obj, @"osd", YES, nowMs);
    NSDictionary *identify = id_host_hud_valid_timed_dict(obj, @"identify", NO, nowMs);

    NSNumber *key = @(displayID);
    IDHostHudPanel *panel = gHostHudPanels[key];

    NSRect screenFrame = id_annotation_cocoa_frame_for_display(displayID);
    if (screenFrame.size.width < 64.0 || screenFrame.size.height < 64.0) {
        id_host_hud_destroy_panel(key, panel);
        return;
    }

    if (!statusCard && !securityAlert && !qrCard && !osd && !identify) {
        id_host_hud_destroy_panel(key, panel);
        return;
    }

    CGRect flippedBounds = id_host_hud_content_bounds_flipped(
        statusCard, securityAlert, qrCard, osd, identify, screenFrame.size, nowMs
    );
    if (CGRectIsNull(flippedBounds)) {
        id_host_hud_destroy_panel(key, panel);
        return;
    }
    NSRect panelFrame = id_host_hud_cocoa_panel_frame(screenFrame, flippedBounds);

    if (!panel) {
        panel = id_host_hud_create_panel(displayID, panelFrame);
        gHostHudPanels[key] = panel;
    } else if (!NSEqualRects(panel.frame, panelFrame)) {
        [panel setFrame:panelFrame display:NO];
    }

    panel.displayID = displayID;
    panel.hudView.displaySize = screenFrame.size;
    panel.hudView.contentOrigin = flippedBounds.origin;
    panel.hudView.statusCard = statusCard;
    panel.hudView.securityAlert = securityAlert;
    panel.hudView.qrCard = qrCard;
    panel.hudView.osd = osd;
    panel.hudView.identify = identify;
    [panel.hudView refreshHudTimer];
    [panel.hudView setNeedsDisplay:YES];
    [panel orderFrontRegardless];
}

void id_macos_host_hud_update(uint32_t display_id, const char *json_utf8) {
    @autoreleasepool {
        if (display_id == 0 || !json_utf8) return;
        NSString *jsonStr = [NSString stringWithUTF8String:json_utf8];
        if (!jsonStr) return;
        if ([NSThread isMainThread]) {
            id_host_hud_apply_on_main(display_id, jsonStr);
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    id_host_hud_apply_on_main(display_id, jsonStr);
                }
            });
        }
    }
}

void id_macos_host_hud_clear_all(void) {
    @autoreleasepool {
        void (^work)(void) = ^{
            if (!gHostHudPanels) return;
            for (NSNumber *k in [gHostHudPanels allKeys]) {
                id_host_hud_destroy_panel(k, gHostHudPanels[k]);
            }
        };
        if ([NSThread isMainThread]) {
            work();
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    work();
                }
            });
        }
    }
}

// =========================================================================
// Global Carbon Hotkeys
// =========================================================================

static uint32_t id_annotation_display_id_under_cursor(void) {
    CGDirectDisplayID mainID = CGMainDisplayID();
    CGRect mainBounds = CGDisplayBounds(mainID);
    NSPoint cocoaPt = [NSEvent mouseLocation];
    CGPoint cgPt = CGPointMake(cocoaPt.x, mainBounds.size.height - cocoaPt.y);
    CGDirectDisplayID hit = 0;
    uint32_t count = 0;
    if (CGGetDisplaysWithPoint(cgPt, 1, &hit, &count) == kCGErrorSuccess && count > 0 && hit != 0) {
        return (uint32_t)hit;
    }
    return (uint32_t)mainID;
}

static OSStatus id_global_hotkey_event_handler(
    EventHandlerCallRef nextHandler,
    EventRef event,
    void *userData
) {
    (void)nextHandler;
    (void)userData;
    EventHotKeyID hkId;
    if (GetEventParameter(
            event,
            kEventParamDirectObject,
            typeEventHotKeyID,
            NULL,
            sizeof(hkId),
            NULL,
            &hkId) != noErr) {
        return eventNotHandledErr;
    }
    if (hkId.signature != 0x4944414Eu || hkId.id < 1 || hkId.id > ID_MAX_GLOBAL_HOTKEYS) {
        return eventNotHandledErr;
    }
    os_unfair_lock_lock(&gAnnotCbLock);
    id_global_hotkey_cb_t fn = gGlobalHotkeyCb;
    os_unfair_lock_unlock(&gAnnotCbLock);
    if (fn) {
        uint32_t curDisplay = id_annotation_display_id_under_cursor();
        fn((int32_t)(hkId.id - 1), curDisplay);
    }
    return noErr;
}

static UInt32 id_annotation_carbon_modifiers(uint8_t mods) {
    // Matches Rust KEY_MOD_* bitmask in src/protocol/messages.rs:
    // bit 0 = Shift (1), bit 1 = Ctrl (2), bit 2 = Alt/Option (4), bit 3 = Cmd/Meta (8).
    UInt32 out = 0;
    if (mods & 1u) out |= shiftKey;
    if (mods & 2u) out |= controlKey;
    if (mods & 4u) out |= optionKey;
    if (mods & 8u) out |= cmdKey;
    return out;
}

static BOOL id_is_function_vk(int vk) {
    static const int kFnVks[12] = {
        0x7A, 0x78, 0x63, 0x76, // F1-F4
        0x60, 0x61, 0x62, 0x64, // F5-F8
        0x65, 0x6D, 0x67, 0x6F, // F9-F12
    };
    for (int i = 0; i < 12; i++) {
        if (kFnVks[i] == vk) return YES;
    }
    return NO;
}

static void id_global_apply_hotkeys_on_main(NSArray<NSDictionary *> *items) {
    if (!id_annotation_has_gui_session()) return;
    id_annotation_ensure_nsapp();
    for (int i = 0; i < ID_MAX_GLOBAL_HOTKEYS; i++) {
        if (gGlobalHotkeyRefs[i]) {
            UnregisterEventHotKey(gGlobalHotkeyRefs[i]);
            gGlobalHotkeyRefs[i] = NULL;
        }
    }
    if (items.count == 0) return;
    if (!gGlobalHotkeyHandlerRef) {
        EventTypeSpec spec;
        spec.eventClass = kEventClassKeyboard;
        spec.eventKind = kEventHotKeyPressed;
        InstallApplicationEventHandler(
            NewEventHandlerUPP(id_global_hotkey_event_handler),
            1,
            &spec,
            NULL,
            &gGlobalHotkeyHandlerRef
        );
    }
    for (NSDictionary *item in items) {
        int slot = [item[@"slot"] intValue];
        int vk = [item[@"vk"] intValue];
        uint8_t mod = (uint8_t)[item[@"mod"] unsignedIntValue];
        if (slot < 0 || slot >= ID_MAX_GLOBAL_HOTKEYS || vk < 0) continue;
        if (mod == 0 && !id_is_function_vk(vk)) continue;
        EventHotKeyID hkId;
        hkId.signature = 0x4944414Eu;
        hkId.id = (UInt32)(slot + 1);
        UInt32 carbonMods = id_annotation_carbon_modifiers(mod);
        RegisterEventHotKey(
            (UInt32)vk,
            carbonMods,
            hkId,
            GetApplicationEventTarget(),
            0,
            &gGlobalHotkeyRefs[slot]
        );
    }
}

int32_t id_macos_global_hotkey_set_cb(id_global_hotkey_cb_t cb) {
    os_unfair_lock_lock(&gAnnotCbLock);
    gGlobalHotkeyCb = cb;
    os_unfair_lock_unlock(&gAnnotCbLock);
    return 1;
}

void id_macos_global_hotkey_set_bindings(
    const int32_t *slots,
    const int32_t *vks,
    const uint8_t *mods,
    int32_t count
) {
    @autoreleasepool {
        NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
        int32_t n = count < 0 ? 0 : (count > ID_MAX_GLOBAL_HOTKEYS ? ID_MAX_GLOBAL_HOTKEYS : count);
        if (slots && vks && mods) {
            for (int32_t i = 0; i < n; i++) {
                [items addObject:@{
                    @"slot": @(slots[i]),
                    @"vk": @(vks[i]),
                    @"mod": @(mods[i]),
                }];
            }
        }
        NSArray<NSDictionary *> *snapshot = [items copy];
        void (^work)(void) = ^{
            id_global_apply_hotkeys_on_main(snapshot);
        };
        if ([NSThread isMainThread]) {
            work();
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    work();
                }
            });
        }
    }
}
