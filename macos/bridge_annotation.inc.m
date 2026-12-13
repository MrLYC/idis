// Native macOS per-display transparent click-through annotation overlay.
// Supports simultaneous multi-viewer strokes (each in its assigned color), auto-fading
// laser strokes, and optional Host local mouse/trackpad drawing mode (Esc to exit).

#define ID_MAX_GLOBAL_HOTKEYS 32
typedef void (*id_annotation_host_cb_t)(uint32_t display_id, int32_t kind, float x, float y);
typedef void (*id_global_hotkey_cb_t)(int32_t slot_id, uint32_t cursor_display_id);
static os_unfair_lock gAnnotCbLock = OS_UNFAIR_LOCK_INIT;
static id_annotation_host_cb_t gAnnotHostCb = NULL;
static id_global_hotkey_cb_t gGlobalHotkeyCb = NULL;
static EventHandlerRef gGlobalHotkeyHandlerRef = NULL;
static EventHotKeyRef gGlobalHotkeyRefs[ID_MAX_GLOBAL_HOTKEYS] = { NULL };

static BOOL id_annotation_has_gui_session(void) {
    CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
    if (!sess) return NO;
    CFRelease(sess);
    return YES;
}

static uint64_t id_annotation_unix_ms(void) {
    NSTimeInterval sec = [[NSDate date] timeIntervalSince1970];
    return sec > 0.0 ? (uint64_t)(sec * 1000.0) : 0ULL;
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

@interface IDAnnotationOverlayView : NSView
@property (nonatomic, assign) uint32_t displayID;
@property (nonatomic, copy) NSArray<NSDictionary *> *strokes;
@property (nonatomic, assign) BOOL drawMode;
@property (nonatomic, copy) NSString *drawColor;
@property (nonatomic, assign) BOOL drawLaser;
@property (nonatomic, assign) BOOL ipadDrawMode;
@property (nonatomic, copy) NSString *ipadDrawColor;
@property (nonatomic, assign) uint32_t exitHotkeyVK;
@property (nonatomic, assign) uint8_t exitHotkeyMods;
@property (nonatomic, copy) NSString *exitHotkeyLabel;
@property (nonatomic, assign) BOOL suppressDoubleClickStroke;
@property (nonatomic, strong) NSTimer *laserTimer;
- (void)refreshLaserTimer;
@end

@implementation IDAnnotationOverlayView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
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

- (void)rightMouseDown:(NSEvent *)event {
    (void)event;
    if (!self.drawMode) return;
    // Right-click: clear host's own strokes on this screen.
    id_annotation_emit_host_event(self.displayID, 5, CGPointZero);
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

- (void)refreshLaserTimer {
    BOOL hasLaser = NO;
    uint64_t nowMs = id_annotation_unix_ms();
    for (NSDictionary *st in self.strokes) {
        if ([st[@"laser"] boolValue]) {
            BOOL finished = [st[@"finished"] boolValue];
            uint64_t updatedMs = [st[@"updated_ms"] unsignedLongLongValue];
            if (!finished || nowMs <= updatedMs + 2800ULL) {
                hasLaser = YES;
                break;
            }
        }
    }
    if (hasLaser) {
        if (!self.laserTimer) {
            __weak typeof(self) weakSelf = self;
            self.laserTimer = [NSTimer scheduledTimerWithTimeInterval:(1.0 / 30.0)
                                                              repeats:YES
                                                                block:^(NSTimer * _Nonnull t) {
                IDAnnotationOverlayView *strongSelf = weakSelf;
                if (!strongSelf) {
                    [t invalidate];
                    return;
                }
                [strongSelf setNeedsDisplay:YES];
                [strongSelf refreshLaserTimer];
            }];
        }
    } else if (self.laserTimer) {
        [self.laserTimer invalidate];
        self.laserTimer = nil;
    }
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

    for (NSDictionary *st in self.strokes) {
        NSArray *pts = st[@"points"];
        if (![pts isKindOfClass:[NSArray class]] || pts.count == 0) continue;

        BOOL isLaser = [st[@"laser"] boolValue];
        BOOL finished = [st[@"finished"] boolValue];
        uint64_t updatedMs = [st[@"updated_ms"] unsignedLongLongValue];
        CGFloat alpha = 1.0;
        if (isLaser && finished && nowMs > updatedMs) {
            uint64_t age = nowMs - updatedMs;
            if (age >= 2800ULL) continue;
            if (age > 1500ULL) {
                alpha = fmax(0.0, 1.0 - ((double)(age - 1500ULL) / 1300.0));
            }
        }

        CGFloat r = 0.784, g = 0.361, b = 0.361;
        id_annotation_parse_hex(st[@"color"], &r, &g, &b);
        double rawWidth = [st[@"width"] doubleValue];
        if (rawWidth < 1.5) rawWidth = 4.0;
        CGFloat strokeW = (CGFloat)rawWidth * scaleFactor;

        CGMutablePathRef path = CGPathCreateMutable();
        NSArray *p0 = pts[0];
        if (![p0 isKindOfClass:[NSArray class]] || p0.count < 2) {
            CGPathRelease(path);
            continue;
        }
        CGPoint firstPt = CGPointMake([p0[0] doubleValue] * w, [p0[1] doubleValue] * h);
        CGPathMoveToPoint(path, NULL, firstPt.x, firstPt.y);

        if (pts.count == 1) {
            CGPathAddLineToPoint(path, NULL, firstPt.x + 0.5, firstPt.y + 0.5);
        } else {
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
        }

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

    if (self.drawMode || self.ipadDrawMode) {
        // Compact top-center status pill only (no screen border highlight) when direct drawing is active.
        CGFloat r = 0.784, g = 0.361, b = 0.361;
        id_annotation_parse_hex(self.drawMode ? self.drawColor : self.ipadDrawColor, &r, &g, &b);
        CGContextSaveGState(ctx);

        NSString *hkLabel = (self.exitHotkeyLabel.length > 0) ? self.exitHotkeyLabel : @"Esc";
        NSString *badgeText = self.drawMode
            ? (self.drawLaser
                ? [NSString stringWithFormat:@"✦ 本机激光笔涂鸦中 · %@ 退出", hkLabel]
                : [NSString stringWithFormat:@"✏ 本机涂鸦中 · %@ 退出", hkLabel])
            : @"✏ iPad 涂鸦中（边缘短滑退出）";
        NSDictionary *attrs = @{
            NSFontAttributeName: [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName: [NSColor whiteColor],
        };
        NSSize textSz = [badgeText sizeWithAttributes:attrs];
        CGFloat pillW = textSz.width + 28.0;
        CGFloat pillH = 28.0;
        CGRect pillRect = CGRectMake((w - pillW) * 0.5, 36.0, pillW, pillH);
        NSBezierPath *pill = [NSBezierPath bezierPathWithRoundedRect:pillRect xRadius:14.0 yRadius:14.0];
        [[NSColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.86] setFill];
        [pill fill];
        [[NSColor colorWithRed:r green:g blue:b alpha:0.95] setStroke];
        pill.lineWidth = 1.5;
        [pill stroke];
        [badgeText drawAtPoint:NSMakePoint(pillRect.origin.x + 14.0, pillRect.origin.y + (pillH - textSz.height) * 0.5)
                withAttributes:attrs];
        CGContextRestoreGState(ctx);
    }
}

@end

@interface IDAnnotationPanel : NSPanel
@property (nonatomic, strong) IDAnnotationOverlayView *overlayView;
@end

@implementation IDAnnotationPanel
- (BOOL)canBecomeKeyWindow {
    return self.overlayView.drawMode;
}
- (BOOL)canBecomeMainWindow {
    return NO;
}
@end

static NSMutableDictionary<NSNumber *, IDAnnotationPanel *> *gAnnotationPanels = nil;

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

static void id_annotation_apply_exit_hotkey(IDAnnotationOverlayView *view, NSDictionary *obj) {
    id rawVK = obj[@"exit_hotkey_vk"];
    id rawMods = obj[@"exit_hotkey_mods"];
    id rawLabel = obj[@"exit_hotkey_label"];
    view.exitHotkeyVK = [rawVK isKindOfClass:[NSNumber class]] ? [rawVK unsignedIntValue] : 53u;
    view.exitHotkeyMods = [rawMods isKindOfClass:[NSNumber class]]
        ? (uint8_t)([rawMods unsignedIntValue] & 0x0Fu)
        : 0u;
    view.exitHotkeyLabel = ([rawLabel isKindOfClass:[NSString class]] && [rawLabel length] > 0)
        ? rawLabel
        : @"Esc";
}

static void id_annotation_apply_on_main(uint32_t displayID, NSString *jsonStr) {
    if (!id_annotation_has_gui_session()) return;
    if (!NSApp) {
        [NSApplication sharedApplication];
    }
    if (!gAnnotationPanels) {
        gAnnotationPanels = [NSMutableDictionary dictionary];
    }

    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![obj isKindOfClass:[NSDictionary class]]) return;

    BOOL drawMode = [obj[@"draw_mode"] boolValue];
    NSString *drawColor = [obj[@"draw_color"] isKindOfClass:[NSString class]] ? obj[@"draw_color"] : @"#C85C5C";
    BOOL drawLaser = [obj[@"draw_laser"] boolValue];
    BOOL ipadDrawMode = [obj[@"ipad_draw_mode"] boolValue];
    NSString *ipadDrawColor = [obj[@"ipad_draw_color"] isKindOfClass:[NSString class]] ? obj[@"ipad_draw_color"] : @"#5286B8";
    NSArray *strokes = [obj[@"strokes"] isKindOfClass:[NSArray class]] ? obj[@"strokes"] : @[];

    NSNumber *key = @(displayID);
    IDAnnotationPanel *panel = gAnnotationPanels[key];

    if (!drawMode && !ipadDrawMode && strokes.count == 0) {
        if (panel) {
            panel.overlayView.strokes = @[];
            panel.overlayView.drawMode = NO;
            panel.overlayView.ipadDrawMode = NO;
            [panel.overlayView refreshLaserTimer];
            panel.ignoresMouseEvents = YES;
            [panel orderOut:nil];
        }
        return;
    }

    NSRect frame = id_annotation_cocoa_frame_for_display(displayID);
    if (frame.size.width < 64.0 || frame.size.height < 64.0) {
        if (panel) {
            panel.overlayView.strokes = @[];
            panel.overlayView.drawMode = NO;
            panel.overlayView.ipadDrawMode = NO;
            [panel.overlayView refreshLaserTimer];
            [panel orderOut:nil];
        }
        return;
    }

    if (!panel) {
        panel = [[IDAnnotationPanel alloc]
            initWithContentRect:frame
                      styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                        backing:NSBackingStoreBuffered
                          defer:NO];
        panel.opaque = NO;
        panel.backgroundColor = [NSColor clearColor];
        panel.hasShadow = NO;
        panel.level = CGShieldingWindowLevel() - 1;
        panel.collectionBehavior =
            NSWindowCollectionBehaviorCanJoinAllSpaces |
            NSWindowCollectionBehaviorFullScreenAuxiliary |
            NSWindowCollectionBehaviorStationary |
            NSWindowCollectionBehaviorIgnoresCycle;
        panel.hidesOnDeactivate = NO;
        panel.releasedWhenClosed = NO;

        IDAnnotationOverlayView *view = [[IDAnnotationOverlayView alloc] initWithFrame:NSMakeRect(0, 0, frame.size.width, frame.size.height)];
        view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        view.displayID = displayID;
        panel.overlayView = view;
        panel.contentView = view;
        gAnnotationPanels[key] = panel;
    } else if (!NSEqualRects(panel.frame, frame)) {
        [panel setFrame:frame display:NO];
    }

    BOOL prevDraw = panel.overlayView.drawMode;
    panel.overlayView.displayID = displayID;
    panel.overlayView.strokes = strokes;
    panel.overlayView.drawMode = drawMode;
    panel.overlayView.drawColor = drawColor;
    panel.overlayView.drawLaser = drawLaser;
    panel.overlayView.ipadDrawMode = ipadDrawMode;
    panel.overlayView.ipadDrawColor = ipadDrawColor;
    id_annotation_apply_exit_hotkey(panel.overlayView, obj);
    panel.ignoresMouseEvents = !drawMode;
    [panel.overlayView refreshLaserTimer];
    [panel.overlayView setNeedsDisplay:YES];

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
                IDAnnotationPanel *panel = gAnnotationPanels[k];
                panel.overlayView.strokes = @[];
                panel.overlayView.drawMode = NO;
                panel.overlayView.ipadDrawMode = NO;
                [panel.overlayView refreshLaserTimer];
                panel.ignoresMouseEvents = YES;
                [panel orderOut:nil];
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

static void id_global_apply_hotkeys_on_main(NSArray<NSDictionary *> *items) {
    if (!id_annotation_has_gui_session()) return;
    if (!NSApp) {
        [NSApplication sharedApplication];
    }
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
        if (slot < 0 || slot >= ID_MAX_GLOBAL_HOTKEYS || vk < 0 || mod == 0) continue;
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
