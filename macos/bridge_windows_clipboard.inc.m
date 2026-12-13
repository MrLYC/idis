static BOOL id_is_regular_gui_pid(pid_t pid, NSMutableDictionary<NSNumber *, NSNumber *> *cache) {
    if (pid <= 0) return NO;
    NSNumber *key = @(pid);
    if (cache) {
        NSNumber *cached = cache[key];
        if (cached) return cached.boolValue;
    }
    NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
    BOOL regular = (app != nil && app.activationPolicy == NSApplicationActivationPolicyRegular);
    if (cache) {
        cache[key] = @(regular);
    }
    return regular;
}

static BOOL id_window_passes_share_filter(
    NSDictionary *info,
    pid_t selfPid,
    NSMutableDictionary<NSNumber *, NSNumber *> *regularCache,
    NSString **outOwner,
    NSString **outTitle,
    uint32_t *outW,
    uint32_t *outH,
    BOOL *outOnScreen
) {
    NSNumber *layerNum = info[(id)kCGWindowLayer];
    if (!layerNum) return NO;
    int layer = layerNum.intValue;
    // Standard desktop windows live on layer 0; allow floating app windows (e.g. iTerm2 Hotkey Window) on layer 3.
    if (layer != 0 && layer != 3) return NO;
    NSNumber *pidNum = info[(id)kCGWindowOwnerPID];
    pid_t pid = pidNum ? (pid_t)pidNum.intValue : 0;
    if (pid == selfPid) return NO;
    NSString *owner = info[(id)kCGWindowOwnerName];
    if (![owner isKindOfClass:[NSString class]] || owner.length == 0) return NO;
    NSString *title = info[(id)kCGWindowName];
    if (![title isKindOfClass:[NSString class]]) title = @"";
    title = [title stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (id_is_skipped_shareable_window(owner, title)) return NO;
    NSNumber *sharingNum = info[(id)kCGWindowSharingState];
    if (sharingNum && sharingNum.intValue == kCGWindowSharingNone) return NO;
    NSNumber *alphaNum = info[(id)kCGWindowAlpha];
    if (alphaNum && alphaNum.doubleValue <= 0.01) return NO;
    CGRect bounds = CGRectZero;
    CFDictionaryRef bDict = (__bridge CFDictionaryRef)info[(id)kCGWindowBounds];
    if (!bDict || !CGRectMakeWithDictionaryRepresentation(bDict, &bounds)) return NO;
    uint32_t w = (uint32_t)llround(bounds.size.width);
    uint32_t h = (uint32_t)llround(bounds.size.height);
    if (w < 120 || h < 80) return NO;
    BOOL onScreen = [info[(id)kCGWindowIsOnscreen] boolValue];
    BOOL isRegular = id_is_regular_gui_pid(pid, regularCache);
    if (layer == 3 && !(isRegular && w >= 200 && h >= 140)) return NO;
    // Stage Manager / Minimal-titlebar apps (such as iTerm2) frequently report an empty
    // kCGWindowName while docked off-stage (onScreen == NO). Retain them when owned by a
    // regular GUI application with non-trivial window dimensions, while skipping macOS's
    // unmapped 500x500 default NSWindow backing stubs that carry no real window content.
    if (!onScreen && title.length == 0) {
        if (w == 500 && h == 500) return NO;
        if (!(isRegular && w >= 200 && h >= 140)) return NO;
    }
    if (outOwner) *outOwner = owner;
    if (outTitle) *outTitle = title;
    if (outW) *outW = w;
    if (outH) *outH = h;
    if (outOnScreen) *outOnScreen = onScreen;
    return YES;
}

char *id_macos_list_shareable_windows(void) {
    @autoreleasepool {
        CFArrayRef arr = CGWindowListCopyWindowInfo(
            kCGWindowListOptionAll | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (!arr) return strdup("[]");
        pid_t selfPid = getpid();
        NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
        NSMutableDictionary<NSNumber *, NSNumber *> *regularCache = [NSMutableDictionary dictionary];
        CFIndex count = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < count; i++) {
            NSDictionary *info = (__bridge NSDictionary *)CFArrayGetValueAtIndex(arr, i);
            NSNumber *widNum = info[(id)kCGWindowNumber];
            uint32_t wid = widNum ? widNum.unsignedIntValue : 0;
            if (wid == 0) continue;
            NSString *owner = nil;
            NSString *title = nil;
            uint32_t w = 0, h = 0;
            BOOL onScreen = NO;
            if (!id_window_passes_share_filter(info, selfPid, regularCache, &owner, &title, &w, &h, &onScreen)) {
                continue;
            }
            [items addObject:@{
                @"id": @(wid),
                @"app": owner,
                @"title": title,
                @"width": @(w),
                @"height": @(h),
                @"on_screen": @(onScreen),
            }];
        }
        CFRelease(arr);
        [items sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            BOOL oa = [a[@"on_screen"] boolValue];
            BOOL ob = [b[@"on_screen"] boolValue];
            if (oa != ob) return oa ? NSOrderedAscending : NSOrderedDescending;
            NSComparisonResult appCmp = [a[@"app"] localizedCaseInsensitiveCompare:b[@"app"]];
            if (appCmp != NSOrderedSame) return appCmp;
            return [a[@"id"] compare:b[@"id"]];
        }];
        if (items.count > 80) {
            [items removeObjectsInRange:NSMakeRange(80, items.count - 80)];
        }
        NSError *jsonErr = nil;
        NSData *data = [NSJSONSerialization dataWithJSONObject:items options:0 error:&jsonErr];
        if (!data || jsonErr) return strdup("[]");
        char *buf = (char *)malloc(data.length + 1);
        if (!buf) return NULL;
        memcpy(buf, data.bytes, data.length);
        buf[data.length] = '\0';
        return buf;
    }
}

char *id_macos_get_shareable_window(uint32_t window_id) {
    @autoreleasepool {
        if (window_id == 0) return NULL;
        NSDictionary *info = id_copy_window_info_by_id(window_id);
        if (!info) return NULL;
        pid_t selfPid = getpid();
        NSString *owner = nil;
        NSString *title = nil;
        uint32_t w = 0, h = 0;
        BOOL onScreen = NO;
        if (!id_window_passes_share_filter(info, selfPid, nil, &owner, &title, &w, &h, &onScreen)) {
            return NULL;
        }
        NSDictionary *matched = @{
            @"id": @(window_id),
            @"app": owner,
            @"title": title,
            @"width": @(w),
            @"height": @(h),
            @"on_screen": @(onScreen),
        };
        NSError *jsonErr = nil;
        NSData *data = [NSJSONSerialization dataWithJSONObject:matched options:0 error:&jsonErr];
        if (!data || jsonErr) return NULL;
        char *buf = (char *)malloc(data.length + 1);
        if (!buf) return NULL;
        memcpy(buf, data.bytes, data.length);
        buf[data.length] = '\0';
        return buf;
    }
}

static CGRect id_macos_display_usable_cg_bounds(uint32_t target_display_id, BOOL *outFound) {
    if (outFound) *outFound = NO;
    if (target_display_id == 0) return CGRectZero;
    CGDirectDisplayID did = (CGDirectDisplayID)target_display_id;
    CGFloat mainHeight = CGDisplayBounds(CGMainDisplayID()).size.height;
    if ([NSThread isMainThread] && mainHeight > 0.0) {
        for (NSScreen *scr in [NSScreen screens]) {
            NSNumber *num = scr.deviceDescription[@"NSScreenNumber"];
            if (num && num.unsignedIntValue == target_display_id) {
                NSRect vis = scr.visibleFrame;
                if (vis.size.width >= 64.0 && vis.size.height >= 64.0) {
                    if (outFound) *outFound = YES;
                    return CGRectMake(
                        vis.origin.x,
                        mainHeight - (vis.origin.y + vis.size.height),
                        vis.size.width,
                        vis.size.height
                    );
                }
            }
        }
    }
    CGRect raw = CGDisplayBounds(did);
    if (raw.size.width >= 64.0 && raw.size.height >= 64.0) {
        if (outFound) *outFound = YES;
        if (raw.size.height > 100.0) {
            // Reserve menu bar strip so the window titlebar is never placed under the top bar.
            raw.origin.y += 28.0;
            raw.size.height -= 28.0;
        }
        return raw;
    }
    return CGRectZero;
}

static BOOL id_ax_read_point(AXUIElementRef elem, CFStringRef attr, CGPoint *outPt) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(elem, attr, &ref) != kAXErrorSuccess || !ref) return NO;
    BOOL ok = (CFGetTypeID(ref) == AXValueGetTypeID() &&
               AXValueGetValue((AXValueRef)ref, kAXValueTypeCGPoint, outPt));
    CFRelease(ref);
    return ok;
}

static BOOL id_ax_read_size(AXUIElementRef elem, CFStringRef attr, CGSize *outSz) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(elem, attr, &ref) != kAXErrorSuccess || !ref) return NO;
    BOOL ok = (CFGetTypeID(ref) == AXValueGetTypeID() &&
               AXValueGetValue((AXValueRef)ref, kAXValueTypeCGSize, outSz));
    CFRelease(ref);
    return ok;
}

static BOOL id_ax_write_point(AXUIElementRef elem, CGPoint pt) {
    Boolean settable = false;
    if (AXUIElementIsAttributeSettable(elem, kAXPositionAttribute, &settable) != kAXErrorSuccess || !settable) {
        return NO;
    }
    AXValueRef val = AXValueCreate(kAXValueTypeCGPoint, &pt);
    if (!val) return NO;
    AXError err = AXUIElementSetAttributeValue(elem, kAXPositionAttribute, val);
    CFRelease(val);
    return (err == kAXErrorSuccess);
}

static BOOL id_ax_write_size(AXUIElementRef elem, CGSize sz) {
    Boolean settable = false;
    if (AXUIElementIsAttributeSettable(elem, kAXSizeAttribute, &settable) != kAXErrorSuccess || !settable) {
        return NO;
    }
    AXValueRef val = AXValueCreate(kAXValueTypeCGSize, &sz);
    if (!val) return NO;
    AXError err = AXUIElementSetAttributeValue(elem, kAXSizeAttribute, val);
    CFRelease(val);
    return (err == kAXErrorSuccess);
}

int32_t id_macos_activate_window(uint32_t window_id, uint32_t target_display_id) {
    @autoreleasepool {
        if (window_id == 0) return -1;
        NSDictionary *info = id_copy_window_info_by_id(window_id);
        if (!info) return -1;
        NSNumber *pidNum = info[(id)kCGWindowOwnerPID];
        pid_t pid = pidNum ? (pid_t)pidNum.intValue : 0;
        if (pid <= 0) return -1;
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        if (!app) return -1;

        BOOL wantMove = (target_display_id != 0);
        CGRect targetUsable = CGRectZero;
        if (wantMove) {
            if (!AXIsProcessTrusted()) {
                return -2;
            }
            BOOL foundDisp = NO;
            targetUsable = id_macos_display_usable_cg_bounds(target_display_id, &foundDisp);
            if (!foundDisp || targetUsable.size.width < 64.0 || targetUsable.size.height < 64.0) {
                return -3;
            }
        }

        [app unhide];
        if (!wantMove) {
            // NSApplicationActivateAllWindows | NSApplicationActivateIgnoringOtherApps (1 | 2 = 3)
            // brings the app out of Stage Manager / background Spaces cleanly across macOS 12–15+.
            [app activateWithOptions:(NSApplicationActivationOptions)(1u | 2u)];
        }

        int32_t moveResult = wantMove ? -4 : 0;
        if (AXIsProcessTrusted()) {
            NSString *targetTitle = info[(id)kCGWindowName];
            if (![targetTitle isKindOfClass:[NSString class]]) targetTitle = @"";
            CGRect targetBounds = CGRectZero;
            CFDictionaryRef bDict = (__bridge CFDictionaryRef)info[(id)kCGWindowBounds];
            BOOL hasBounds = (bDict && CGRectMakeWithDictionaryRepresentation(bDict, &targetBounds));

            AXUIElementRef appElem = AXUIElementCreateApplication(pid);
            if (appElem) {
                AXUIElementSetMessagingTimeout(appElem, 0.5f);
                IDAXUIElementGetWindowFn axGetWin =
                    (IDAXUIElementGetWindowFn)dlsym(RTLD_DEFAULT, "_AXUIElementGetWindow");
                CFTypeRef winsRef = NULL;
                if (AXUIElementCopyAttributeValue(appElem, kAXWindowsAttribute, &winsRef) == kAXErrorSuccess
                    && winsRef && CFGetTypeID(winsRef) == CFArrayGetTypeID()) {
                    CFArrayRef wins = (CFArrayRef)winsRef;
                    CFIndex n = CFArrayGetCount(wins);
                    AXUIElementRef bestWin = NULL;
                    double bestScore = 1e18;
                    for (CFIndex i = 0; i < n; i++) {
                        AXUIElementRef wElem = (AXUIElementRef)CFArrayGetValueAtIndex(wins, i);
                        if (!wElem) continue;
                        if (axGetWin) {
                            CGWindowID axWid = 0;
                            if (axGetWin(wElem, &axWid) == kAXErrorSuccess && axWid == (CGWindowID)window_id) {
                                bestWin = wElem;
                                break;
                            }
                        }
                        if (targetTitle.length > 0) {
                            CFTypeRef tRef = NULL;
                            if (AXUIElementCopyAttributeValue(wElem, kAXTitleAttribute, &tRef) == kAXErrorSuccess && tRef) {
                                BOOL titleMatch = (CFGetTypeID(tRef) == CFStringGetTypeID()
                                    && [(__bridge NSString *)tRef isEqualToString:targetTitle]);
                                CFRelease(tRef);
                                if (titleMatch) {
                                    bestWin = wElem;
                                    break;
                                }
                            }
                        }
                        if (hasBounds) {
                            CGSize axSize = CGSizeZero;
                            (void)id_ax_read_size(wElem, kAXSizeAttribute, &axSize);
                            double diff = fabs(axSize.width - targetBounds.size.width) + fabs(axSize.height - targetBounds.size.height);
                            if (diff < bestScore) {
                                bestScore = diff;
                                bestWin = wElem;
                            }
                        } else if (!bestWin) {
                            bestWin = wElem;
                        }
                    }
                    if (!bestWin && n > 0) {
                        bestWin = (AXUIElementRef)CFArrayGetValueAtIndex(wins, 0);
                    }
                    if (bestWin) {
                        AXUIElementSetAttributeValue(bestWin, kAXMinimizedAttribute, kCFBooleanFalse);
                        if (wantMove) {
                            // Temporarily disable Electron/Chromium AXEnhancedUserInterface during move.
                            BOOL restoredEnhancedUi = NO;
                            CFTypeRef enhRef = NULL;
                            if (AXUIElementCopyAttributeValue(appElem, CFSTR("AXEnhancedUserInterface"), &enhRef) == kAXErrorSuccess && enhRef) {
                                if (CFGetTypeID(enhRef) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)enhRef)) {
                                    AXUIElementSetAttributeValue(appElem, CFSTR("AXEnhancedUserInterface"), kCFBooleanFalse);
                                    restoredEnhancedUi = YES;
                                }
                                CFRelease(enhRef);
                            }

                            // Exit native macOS fullscreen Space before moving across displays.
                            CFTypeRef fsRef = NULL;
                            if (AXUIElementCopyAttributeValue(bestWin, CFSTR("AXFullScreen"), &fsRef) == kAXErrorSuccess && fsRef) {
                                if (CFGetTypeID(fsRef) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)fsRef)) {
                                    AXUIElementSetAttributeValue(bestWin, CFSTR("AXFullScreen"), kCFBooleanFalse);
                                }
                                CFRelease(fsRef);
                            }

                            CGPoint curPos = hasBounds ? targetBounds.origin : CGPointZero;
                            CGSize curSize = hasBounds ? targetBounds.size : CGSizeMake(800.0, 600.0);
                            (void)id_ax_read_point(bestWin, kAXPositionAttribute, &curPos);
                            (void)id_ax_read_size(bestWin, kAXSizeAttribute, &curSize);

                            CGFloat newW = fmin(fmax(curSize.width, 120.0), targetUsable.size.width);
                            CGFloat newH = fmin(fmax(curSize.height, 80.0), targetUsable.size.height);
                            BOOL needShrink = (curSize.width > targetUsable.size.width + 1.0 ||
                                               curSize.height > targetUsable.size.height + 1.0);
                            if (needShrink) {
                                (void)id_ax_write_size(bestWin, CGSizeMake(newW, newH));
                            }

                            CGPoint center = CGPointMake(curPos.x + curSize.width * 0.5, curPos.y + curSize.height * 0.5);
                            CGPoint newPos;
                            if (CGRectContainsPoint(targetUsable, center)) {
                                CGFloat maxX = targetUsable.origin.x + fmax(0.0, targetUsable.size.width - newW);
                                CGFloat maxY = targetUsable.origin.y + fmax(0.0, targetUsable.size.height - newH);
                                newPos = CGPointMake(
                                    fmax(targetUsable.origin.x, fmin(maxX, curPos.x)),
                                    fmax(targetUsable.origin.y, fmin(maxY, curPos.y))
                                );
                            } else {
                                newPos = CGPointMake(
                                    targetUsable.origin.x + floor(fmax(0.0, (targetUsable.size.width - newW) * 0.5)),
                                    targetUsable.origin.y + floor(fmax(0.0, (targetUsable.size.height - newH) * 0.5))
                                );
                            }

                            if (id_ax_write_point(bestWin, newPos)) {
                                moveResult = 0;
                                if (needShrink) {
                                    (void)id_ax_write_size(bestWin, CGSizeMake(newW, newH));
                                }
                                // Re-read actual size after cross-DPI move and re-clamp origin inside targetUsable.
                                CGSize afterSz = CGSizeMake(newW, newH);
                                if (id_ax_read_size(bestWin, kAXSizeAttribute, &afterSz)) {
                                    CGFloat effW = fmin(afterSz.width, targetUsable.size.width);
                                    CGFloat effH = fmin(afterSz.height, targetUsable.size.height);
                                    CGFloat maxX = targetUsable.origin.x + fmax(0.0, targetUsable.size.width - effW);
                                    CGFloat maxY = targetUsable.origin.y + fmax(0.0, targetUsable.size.height - effH);
                                    CGPoint clampedPos = CGPointMake(
                                        fmax(targetUsable.origin.x, fmin(maxX, newPos.x)),
                                        fmax(targetUsable.origin.y, fmin(maxY, newPos.y))
                                    );
                                    if (fabs(clampedPos.x - newPos.x) > 1.0 || fabs(clampedPos.y - newPos.y) > 1.0) {
                                        (void)id_ax_write_point(bestWin, clampedPos);
                                    }
                                }
                            }
                            if (restoredEnhancedUi) {
                                AXUIElementSetAttributeValue(appElem, CFSTR("AXEnhancedUserInterface"), kCFBooleanTrue);
                            }
                        }
                        AXUIElementSetAttributeValue(bestWin, kAXMainAttribute, kCFBooleanTrue);
                        AXUIElementSetAttributeValue(appElem, kAXFocusedWindowAttribute, bestWin);
                        AXUIElementPerformAction(bestWin, kAXRaiseAction);
                    }
                }
                if (winsRef) CFRelease(winsRef);
                CFRelease(appElem);
            }
        }
        if (wantMove) {
            if (moveResult == 0) {
                [app activateWithOptions:(NSApplicationActivationOptions)2u];
            }
            return moveResult;
        }
        return 0;
    }
}

char *id_macos_clipboard_read(void) {
    @autoreleasepool {
        CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
        if (!sess) return NULL;
        CFRelease(sess);
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) return NULL;
        NSString *text = [pb stringForType:NSPasteboardTypeString];
        if (!text) return strdup("");
        NSData *utf8 = [text dataUsingEncoding:NSUTF8StringEncoding];
        if (!utf8) return strdup("");
        size_t maxLen = 64u * 1024u;
        size_t copyLen = utf8.length > maxLen ? maxLen : utf8.length;
        // Trim any partial multi-byte UTF-8 sequence at the 64 KiB boundary.
        const uint8_t *bytes = (const uint8_t *)utf8.bytes;
        while (copyLen > 0 && (bytes[copyLen - 1] & 0xC0u) == 0x80u) {
            copyLen--;
        }
        if (copyLen > 0 && (bytes[copyLen - 1] & 0x80u) != 0) {
            uint8_t lead = bytes[copyLen - 1];
            size_t seqLen = (lead & 0xE0u) == 0xC0u ? 2 : ((lead & 0xF0u) == 0xE0u ? 3 : 4);
            if (seqLen > 1) copyLen--;
        }
        char *out = (char *)malloc(copyLen + 1);
        if (!out) return NULL;
        if (copyLen > 0) memcpy(out, bytes, copyLen);
        out[copyLen] = '\0';
        return out;
    }
}

int32_t id_macos_clipboard_write(const char *utf8, size_t len) {
    @autoreleasepool {
        CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
        if (!sess) return -1;
        CFRelease(sess);
        if (!utf8 && len > 0) return -1;
        if (len > 64u * 1024u) return -2;
        NSString *str = len == 0
            ? @""
            : [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding];
        if (!str) return -1;
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) return -1;
        [pb clearContents];
        return [pb setString:str forType:NSPasteboardTypeString] ? 0 : -1;
    }
}

int32_t id_macos_capture_resize(void *handle, uint32_t width, uint32_t height) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        return [ctrl resizeWidth:width height:height] ? 0 : -1;
    }
}

int32_t id_macos_capture_reconfigure(
    void *handle,
    uint32_t width,
    uint32_t height,
    uint32_t fps,
    uint32_t bitrate_mbps,
    uint32_t hidpi,
    uint32_t max_pixel_edge
) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        return [ctrl reconfigureWidth:width height:height fps:fps bitrateMbps:bitrate_mbps hiDPI:hidpi maxPixelEdge:max_pixel_edge] ? 0 : -1;
    }
}

int32_t id_macos_capture_update_stream_quality(
    void *handle,
    uint32_t fps,
    uint32_t bitrate_mbps,
    uint32_t max_pixel_edge
) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        return [ctrl updateStreamFps:fps bitrateMbps:bitrate_mbps maxPixelEdge:max_pixel_edge] ? 0 : -1;
    }
}

int32_t id_macos_capture_set_show_cursor(void *handle, int32_t show_cursor) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        return [ctrl updateShowCursor:(show_cursor != 0)] ? 0 : -1;
    }
}

uint32_t id_macos_capture_display_id(void *handle) {
    if (!handle) return CGMainDisplayID();
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    return atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
}

void id_macos_capture_size(void *handle, uint32_t *out_w, uint32_t *out_h) {
    if (!handle) {
        if (out_w) *out_w = 0;
        if (out_h) *out_h = 0;
        return;
    }
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint64_t packed = atomic_load_explicit(&ctrl->_atomicSize, memory_order_acquire);
    if (out_w) *out_w = (uint32_t)(packed >> 32);
    if (out_h) *out_h = (uint32_t)(packed & 0xFFFFFFFFu);
}

void id_macos_capture_request_keyframe(void *handle) {
    if (!handle) return;
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    atomic_store_explicit(&ctrl->_forceNextKeyframe, YES, memory_order_release);
    if (!ctrl.queue) return;
    __weak typeof(ctrl) weakCtrl = ctrl;
    dispatch_async(ctrl.queue, ^{
        @autoreleasepool {
            IDCaptureController *strongCtrl = weakCtrl;
            if (!strongCtrl
                || atomic_load_explicit(&strongCtrl->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongCtrl->_sleeping, memory_order_acquire)
                || atomic_load_explicit(&strongCtrl->_paused, memory_order_acquire)
                || !strongCtrl.vtSession
                || !strongCtrl.lastPixelBuffer) {
                return;
            }
            // ScreenCaptureKit is damage-driven: if the desktop is static (>80ms since last frame),
            // re-encode the retained pixel buffer with ForceKeyFrame immediately. If a frame was
            // encoded <80ms ago (user just stopped moving), schedule a 90ms fallback check so static
            // desktops never starve waiting IPPP clients!
            uint64_t now = id_monotonic_ns();
            uint64_t last = atomic_load_explicit(&strongCtrl->_lastEncodeNs, memory_order_acquire);
            if (now >= last + (uint64_t)(80ULL * NSEC_PER_MSEC)) {
                id retainedPb = strongCtrl.lastPixelBuffer;
                if (retainedPb) {
                    [strongCtrl encodePixelBuffer:(__bridge CVPixelBufferRef)retainedPb];
                }
            } else {
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(90ULL * NSEC_PER_MSEC)),
                    strongCtrl.queue,
                    ^{
                        @autoreleasepool {
                            IDCaptureController *laterCtrl = weakCtrl;
                            if (!laterCtrl
                                || !atomic_load_explicit(&laterCtrl->_forceNextKeyframe, memory_order_acquire)
                                || atomic_load_explicit(&laterCtrl->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&laterCtrl->_sleeping, memory_order_acquire)
                                || atomic_load_explicit(&laterCtrl->_paused, memory_order_acquire)
                                || !laterCtrl.vtSession
                                || !laterCtrl.lastPixelBuffer) {
                                return;
                            }
                            id retainedPb = laterCtrl.lastPixelBuffer;
                            if (retainedPb) {
                                [laterCtrl encodePixelBuffer:(__bridge CVPixelBufferRef)retainedPb];
                            }
                        }
                    }
                );
            }
        }
    });
}

int32_t id_macos_capture_set_paused(void *handle, int32_t paused) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        BOOL wantPaused = (paused != 0);
        BOOL prev = atomic_exchange_explicit(&ctrl->_paused, wantPaused, memory_order_acq_rel);
        if (prev == wantPaused) return 0;
        if (!ctrl.lifecycleQueue) return 0;
        dispatch_sync(ctrl.lifecycleQueue, ^{
            if (atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
            if (wantPaused) {
                // Keep CGVirtualDisplay alive (preserves window layout), but stop SCStream,
                // release retained pixel buffer, and release display-sleep assertion so Mac can sleep.
                atomic_fetch_add_explicit(&ctrl->_generation, 1, memory_order_acq_rel);
                [ctrl stopScreenCaptureKitLocked];
                if (ctrl.queue) {
                    dispatch_sync(ctrl.queue, ^{
                        ctrl.lastPixelBuffer = nil;
                        ctrl.needsRefine = NO;
                    });
                }
                if (ctrl.sleepAssertionID != 0) {
                    IOPMAssertionRelease(ctrl.sleepAssertionID);
                    ctrl.sleepAssertionID = 0;
                }
                id_diag_log("capture_paused", @"displayID=%u", atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire));
            } else {
                atomic_store_explicit(&ctrl->_forceNextKeyframe, YES, memory_order_release);
                if (ctrl.sleepAssertionID == 0
                    && (atomic_load_explicit(&ctrl->_lowPowerFlags, memory_order_acquire) & 2u) == 0) {
                    IOPMAssertionID assertionID = 0;
                    if (IOPMAssertionCreateWithName(
                            kIOPMAssertionTypePreventUserIdleDisplaySleep,
                            kIOPMAssertionLevelOn,
                            CFSTR("idis active extended display session"),
                            &assertionID) == kIOReturnSuccess) {
                        ctrl.sleepAssertionID = assertionID;
                    }
                }
                if (!atomic_load_explicit(&ctrl->_sleeping, memory_order_acquire)) {
                    __block uint32_t pw = 0;
                    __block uint32_t ph = 0;
                    uint32_t minW = ctrl.windowID != 0 ? 128u : 320u;
                    uint32_t minH = ctrl.windowID != 0 ? 96u : 240u;
                    if (ctrl.queue) {
                        dispatch_sync(ctrl.queue, ^{
                            uint32_t logW = ctrl.requestedLogicalW >= (ctrl.windowID != 0 ? 64u : 320u) ? ctrl.requestedLogicalW : 1024;
                            uint32_t logH = ctrl.requestedLogicalH >= (ctrl.windowID != 0 ? 64u : 240u) ? ctrl.requestedLogicalH : 768;
                            [ctrl computeCapturePixelWidth:&pw height:&ph logicalWidth:logW logicalHeight:logH];
                            if (pw < minW || ph < minH) {
                                pw = ctrl.encWidth >= minW ? ctrl.encWidth : logW;
                                ph = ctrl.encHeight >= minH ? ctrl.encHeight : logH;
                            }
                            if (pw >= minW && ph >= minH) {
                                if (pw != ctrl.encWidth || ph != ctrl.encHeight || !ctrl.vtSession) {
                                    [ctrl createEncoderWidth:pw height:ph];
                                }
                                uint64_t packed = ((uint64_t)pw << 32) | (uint64_t)ph;
                                atomic_store_explicit(&ctrl->_atomicSize, packed, memory_order_release);
                            }
                        });
                    }
                    if (pw < minW || ph < minH) {
                        uint64_t packed = atomic_load_explicit(&ctrl->_atomicSize, memory_order_acquire);
                        pw = (uint32_t)(packed >> 32);
                        ph = (uint32_t)(packed & 0xFFFFFFFFu);
                    }
                    if (![ctrl startScreenCaptureKitLockedWithWidth:pw height:ph]) {
                        [ctrl scheduleCaptureRestartAfterMs:300 targetW:pw targetH:ph attempt:0];
                    }
                }
                id_diag_log("capture_resumed", @"displayID=%u", atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire));
            }
        });
        return 0;
    }
}

// flags bitmask:
//   bit 0 (1): low-power active (release refineVtSession)
//   bit 1 (2): allow_display_sleep (release PreventUserIdleDisplaySleep)
//   bit 2 (4): hardware_power_efficiency (enable VideoToolbox MaximizePowerEfficiency)
int32_t id_macos_capture_set_low_power(void *handle, int32_t flags) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        uint32_t effFlags = flags > 0 ? (uint32_t)flags : 0u;
        BOOL wantLp = (effFlags & 1u) != 0;
        BOOL allowSleep = (effFlags & 2u) != 0;
        BOOL hwPowerEff = (effFlags & 4u) != 0;
        atomic_store_explicit(&ctrl->_lowPowerFlags, effFlags, memory_order_release);
        atomic_store_explicit(&ctrl->_lowPower, wantLp, memory_order_release);
        if (ctrl.queue) {
            dispatch_async(ctrl.queue, ^{
                if (atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
                if (ctrl.vtSession) {
                    VTSessionSetProperty(
                        ctrl.vtSession,
                        CFSTR("MaximizePowerEfficiency"),
                        hwPowerEff ? kCFBooleanTrue : kCFBooleanFalse
                    );
                }
                if (wantLp) {
                    if (ctrl.refineVtSession) {
                        VTCompressionSessionInvalidate(ctrl.refineVtSession);
                        CFRelease(ctrl.refineVtSession);
                        ctrl.refineVtSession = NULL;
                    }
                    ctrl.needsRefine = NO;
                } else if (ctrl.allIntra && !ctrl.refineVtSession && ctrl.encWidth >= 320 && ctrl.encHeight >= 240) {
                    ctrl.refineVtSession = [ctrl buildVTSessionWidth:ctrl.encWidth height:ctrl.encHeight highQualityRefine:YES];
                }
            });
        }
        if (ctrl.lifecycleQueue) {
            dispatch_async(ctrl.lifecycleQueue, ^{
                if (atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
                if (allowSleep) {
                    // Allow macOS display to sleep normally while allow_display_sleep is enabled.
                    if (ctrl.sleepAssertionID != 0) {
                        IOPMAssertionRelease(ctrl.sleepAssertionID);
                        ctrl.sleepAssertionID = 0;
                    }
                } else if (!atomic_load_explicit(&ctrl->_paused, memory_order_acquire) && ctrl.sleepAssertionID == 0) {
                    IOPMAssertionID assertionID = 0;
                    if (IOPMAssertionCreateWithName(
                            kIOPMAssertionTypePreventUserIdleDisplaySleep,
                            kIOPMAssertionLevelOn,
                            CFSTR("idis active extended display session"),
                            &assertionID) == kIOReturnSuccess) {
                        ctrl.sleepAssertionID = assertionID;
                    }
                }
            });
        }
        return 0;
    }
}

void id_macos_capture_stop(void *handle) {
    @autoreleasepool {
        if (!handle) return;
        IDCaptureController *ctrl = (__bridge_transfer IDCaptureController *)handle;
        [ctrl stop];
    }
}

// ============================================================================
// CoreGraphics Input Injection & Cursor Polling
// ============================================================================

int32_t id_macos_is_accessibility_trusted(void) {
    return AXIsProcessTrusted() ? 1 : 0;
}

int32_t id_macos_is_screen_capture_granted(void) {
    return atomic_load_explicit(&gLastScreenCaptureDenied, memory_order_acquire) ? 0 : 1;
}

int32_t id_macos_probe_screen_capture_permission(void) {
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block int32_t granted = 1;
            [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                       onScreenWindowsOnly:YES
                                                         completionHandler:^(SCShareableContent *content, NSError *error) {
                @autoreleasepool {
                    if (error && error.code == -3801) {
                        granted = 0;
                        atomic_store_explicit(&gLastScreenCaptureDenied, YES, memory_order_release);
                        id_diag_log("sc_probe_denied", @"code=%ld err=%@", (long)error.code, error.localizedDescription);
                    } else if (content != nil) {
                        granted = 1;
                        atomic_store_explicit(&gLastScreenCaptureDenied, NO, memory_order_release);
                    }
                    dispatch_semaphore_signal(sem);
                }
            }];
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
            return granted;
        }
        return 1;
    }
}

int32_t id_macos_request_permission(int32_t kind) {
    @autoreleasepool {
        if (kind == 0) {
            if (@available(macOS 10.15, *)) {
                (void)CGRequestScreenCaptureAccess();
            }
            NSURL *url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"];
            if (url) {
                [[NSWorkspace sharedWorkspace] openURL:url];
            }
            return id_macos_probe_screen_capture_permission();
        }
        if (kind == 1) {
            NSDictionary *opts = @{ (__bridge id)kAXTrustedCheckOptionPrompt: @YES };
            Boolean trusted = AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)opts);
            NSURL *url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"];
            if (url) {
                [[NSWorkspace sharedWorkspace] openURL:url];
            }
            return trusted ? 1 : 0;
        }
        return 0;
    }
}

int32_t id_macos_is_screen_locked(void) {
    return id_is_screen_locked() ? 1 : 0;
}

int32_t id_macos_lock_screen(void) {
    @autoreleasepool {
        typedef void (*IDSACLockScreenImmediateFn)(void);
        void *h = dlopen("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login", RTLD_LAZY);
        if (h) {
            IDSACLockScreenImmediateFn fn = (IDSACLockScreenImmediateFn)dlsym(h, "SACLockScreenImmediate");
            if (fn) {
                fn();
                return 1;
            }
        }
        return 0;
    }
}

static void id_macos_ensure_background_app_on_main_thread(void) {
    if (![NSThread isMainThread]) return;
    static dispatch_once_t once;
    static BOOL initialized = NO;
    if (initialized) return;
    // Skip AppKit registration in headless SSH / LaunchDaemon / CI environments with no WindowServer GUI session.
    CFDictionaryRef session = CGSessionCopyCurrentDictionary();
    if (!session) return;
    CFRelease(session);
    dispatch_once(&once, ^{
        NSApplication *app = [NSApplication sharedApplication];
        if (app) {
            [app setActivationPolicy:NSApplicationActivationPolicyProhibited];
            [app finishLaunching];
            initialized = YES;
        }
    });
}

void id_macos_pump_main_runloop(void) {
    @autoreleasepool {
        // Register as a faceless background process (NSApplicationActivationPolicyProhibited) and
        // drain AppKit's WindowServer event queue on the main thread so Activity Monitor /
        // CGSEventIsAppUnresponsive never marks this headless CLI daemon as "Not Responding".
        id_macos_ensure_background_app_on_main_thread();
        if ([NSThread isMainThread] && NSApp != nil) {
            for (int i = 0; i < 32; i++) {
                NSEvent *ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                 untilDate:nil
                                                    inMode:NSDefaultRunLoopMode
                                                   dequeue:YES];
                if (!ev) {
                    break;
                }
                [NSApp sendEvent:ev];
            }
        }
        // Non-blocking drain (0.0s timeout) of pending CoreGraphics / SkyLight display
        // reconfiguration Mach messages on the main CFRunLoop so `CGDisplayBounds` and
        // `CGDisplayCopyDisplayMode` stay fresh across virtual display reconnects/recreates.
        for (int i = 0; i < 32; i++) {
            CFRunLoopRunResult res = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.0, true);
            if (res != kCFRunLoopRunHandledSource) {
                break;
            }
        }
    }
}

int32_t id_macos_resolve_iface_ip(const char *iface_name, uint8_t out_addr[16], int32_t *out_is_v6) {
    if (!iface_name || !iface_name[0] || !out_addr || !out_is_v6) return 0;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0;

    int32_t found = 0;
    int have_v6 = 0;
    int have_global_v6 = 0;
    uint8_t v6_buf[16];
    memset(v6_buf, 0, sizeof(v6_buf));

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (strcmp(ifa->ifa_name, iface_name) != 0) continue;
        if (ifa->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            memcpy(out_addr, &sin->sin_addr, 4);
            *out_is_v6 = 0;
            found = 1;
            break;
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
            int is_ll = (b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
            if (!have_v6 || (!is_ll && !have_global_v6)) {
                memcpy(v6_buf, b, 16);
                have_v6 = 1;
                if (!is_ll) have_global_v6 = 1;
            }
        }
    }
    freeifaddrs(ifap);
    if (!found && have_v6) {
        memcpy(out_addr, v6_buf, 16);
        *out_is_v6 = 1;
        found = 1;
    }
    return found;
}

static CGRect id_resolve_display_bounds(
    IDCaptureController *ctrl,
    CGDirectDisplayID targetDisplay,
    BOOL *outUsedFallback
) {
    CGRect cgBounds = CGDisplayBounds(targetDisplay);
    if (cgBounds.size.width > 0.0 && cgBounds.size.height > 0.0) {
        if (ctrl) {
            os_unfair_lock_lock(&ctrl->_boundsLock);
            ctrl->_scDisplayFrame = cgBounds;
            os_unfair_lock_unlock(&ctrl->_boundsLock);
        }
        if (outUsedFallback) *outUsedFallback = NO;
        return cgBounds;
    }
    if (ctrl) {
        os_unfair_lock_lock(&ctrl->_boundsLock);
        CGRect cached = ctrl->_scDisplayFrame;
        os_unfair_lock_unlock(&ctrl->_boundsLock);
        if (cached.size.width > 0.0 && cached.size.height > 0.0) {
            if (outUsedFallback) *outUsedFallback = YES;
            return cached;
        }
    }
    if (outUsedFallback) *outUsedFallback = NO;
    return CGRectZero;
}

int32_t id_macos_capture_display_bounds(
    void *handle,
    int32_t *out_x,
    int32_t *out_y,
    uint32_t *out_w,
    uint32_t *out_h
) {
    if (!handle) return 0;
    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint32_t did = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID target = (did != 0) ? (CGDirectDisplayID)did : CGMainDisplayID();
    CGRect b = id_resolve_display_bounds(ctrl, target, NULL);
    if (b.size.width < 1.0 || b.size.height < 1.0) return 0;
    if (out_x) *out_x = (int32_t)llround(b.origin.x);
    if (out_y) *out_y = (int32_t)llround(b.origin.y);
    if (out_w) *out_w = (uint32_t)llround(b.size.width);
    if (out_h) *out_h = (uint32_t)llround(b.size.height);
    return 1;
}

static void id_warp_cursor_to_display(
    CGDirectDisplayID targetDisplay,
    CGPoint localPt,
    CGPoint globalPt,
    BOOL usedFallback
) {
    if (!usedFallback) {
        CGDisplayMoveCursorToPoint(targetDisplay, localPt);
    } else {
        // CoreGraphics's local display cache has not yet refreshed `targetDisplay`; warp using
        // authoritative global coordinates from `SCDisplay.frame` directly.
        CGWarpMouseCursorPosition(globalPt);
    }
    CGAssociateMouseAndMouseCursorPosition(true);
}

