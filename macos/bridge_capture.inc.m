// ============================================================================
// VideoToolbox H.264 Annex-B Encoder + ScreenCaptureKit
// ============================================================================

static const uint8_t kAnnexBStartCode[4] = {0x00, 0x00, 0x00, 0x01};

static void clamp_encoded_dimensions_min(
    uint32_t *w,
    uint32_t *h,
    uint32_t maxEdge,
    uint32_t minW,
    uint32_t minH
) {
    uint32_t tw = *w;
    uint32_t th = *h;
    uint32_t cap = (maxEdge >= 320 ? maxEdge : 2048) & ~1u;
    if (tw > cap) {
        th = (uint32_t)((((uint64_t)th * cap + tw / 2) / tw));
        tw = cap;
    }
    if (th > cap) {
        tw = (uint32_t)((((uint64_t)tw * cap + th / 2) / th));
        th = cap;
    }
    if (tw < minW) tw = minW;
    if (th < minH) th = minH;
    uint32_t ew = (tw + 1u) & ~1u;
    uint32_t eh = (th + 1u) & ~1u;
    *w = ew <= cap ? ew : cap;
    *h = eh <= cap ? eh : cap;
}

static void clamp_encoded_dimensions(uint32_t *w, uint32_t *h, uint32_t maxEdge) {
    clamp_encoded_dimensions_min(w, h, maxEdge, 320u, 240u);
}

// Cap SCStreamConfiguration width/height to the actual display's rendered pixel capacity and match
// its aspect ratio so ScreenCaptureKit never allocates an oversized CVPixelBuffer with solid black
// padding on the right and bottom.
static void fit_capture_to_sc_frame(
    uint32_t *cfgW,
    uint32_t *cfgH,
    CGRect scFrame,
    uint32_t hiDPI,
    uint32_t maxEdge
) {
    if (!cfgW || !cfgH) return;
    uint32_t logW = (uint32_t)llround(scFrame.size.width);
    uint32_t logH = (uint32_t)llround(scFrame.size.height);
    if (logW < 320 || logH < 240) return;
    uint32_t scale = hiDPI >= 2 ? 2 : 1;
    uint32_t maxSrcW = (logW * scale) & ~1u;
    uint32_t maxSrcH = (logH * scale) & ~1u;
    if (maxSrcW < 320 || maxSrcH < 240) return;

    uint32_t boundW = MIN(*cfgW, maxSrcW);
    uint32_t boundH = MIN(*cfgH, maxSrcH);
    double rx = (double)boundW / (double)maxSrcW;
    double ry = (double)boundH / (double)maxSrcH;
    double r = MIN(rx, ry);
    if (r > 1.0) r = 1.0;
    uint32_t fitW = ((uint32_t)llround((double)maxSrcW * r)) & ~1u;
    uint32_t fitH = ((uint32_t)llround((double)maxSrcH * r)) & ~1u;
    if (fitW < 320) fitW = 320;
    if (fitH < 240) fitH = 240;
    clamp_encoded_dimensions(&fitW, &fitH, maxEdge);
    *cfgW = fitW;
    *cfgH = fitH;
}

typedef void (^IDCGDisplayStreamFrameAvailableHandler)(
    int32_t status,
    uint64_t displayTime,
    IOSurfaceRef _Nullable frameSurface,
    void * _Nullable updateRef
);
typedef CFTypeRef _Nullable (*IDCGDisplayStreamCreateWithDispatchQueueFn)(
    CGDirectDisplayID display,
    size_t outputWidth,
    size_t outputHeight,
    int32_t pixelFormat,
    CFDictionaryRef _Nullable properties,
    dispatch_queue_t queue,
    IDCGDisplayStreamFrameAvailableHandler _Nullable handler
);
typedef CGError (*IDCGDisplayStreamStartFn)(CFTypeRef stream);
typedef CGError (*IDCGDisplayStreamStopFn)(CFTypeRef stream);
typedef CGImageRef _Nullable (*IDCGDisplayCreateImageFn)(CGDirectDisplayID displayID);
typedef CGImageRef _Nullable (*IDCGWindowListCreateImageFn)(
    CGRect screenBounds,
    CGWindowListOption listOption,
    CGWindowID windowID,
    CGWindowImageOption imageOption
);
typedef AXError (*IDAXUIElementGetWindowFn)(AXUIElementRef element, CGWindowID *windowID);

@protocol IDSCScreenshotManagerProto <NSObject>
+ (void)captureImageWithFilter:(id)contentFilter
                 configuration:(id)config
             completionHandler:(void (^)(CGImageRef _Nullable sampleBuffer, NSError * _Nullable error))completionHandler;
@end

static CVPixelBufferRef id_pixel_buffer_from_cgimage(CGImageRef image, uint32_t dstW, uint32_t dstH) {
    if (!image) return NULL;
    size_t imgW = CGImageGetWidth(image);
    size_t imgH = CGImageGetHeight(image);
    uint32_t w = (dstW >= 320 ? dstW : (uint32_t)imgW) & ~1u;
    uint32_t h = (dstH >= 240 ? dstH : (uint32_t)imgH) & ~1u;
    if (w < 320 || h < 240) return NULL;

    NSDictionary *attrs = @{
        (__bridge NSString *)kCVPixelBufferCGImageCompatibilityKey: @YES,
        (__bridge NSString *)kCVPixelBufferCGBitmapContextCompatibilityKey: @YES,
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    CVPixelBufferRef pb = NULL;
    CVReturn cr = CVPixelBufferCreate(
        kCFAllocatorDefault,
        w,
        h,
        kCVPixelFormatType_32BGRA,
        (__bridge CFDictionaryRef)attrs,
        &pb
    );
    if (cr != kCVReturnSuccess || !pb) return NULL;
    if (CVPixelBufferLockBaseAddress(pb, 0) != kCVReturnSuccess) {
        CVPixelBufferRelease(pb);
        return NULL;
    }
    void *base = CVPixelBufferGetBaseAddress(pb);
    size_t bpr = CVPixelBufferGetBytesPerRow(pb);
    static CGColorSpaceRef sCachedColorSpace = NULL;
    static dispatch_once_t sColorSpaceOnce;
    dispatch_once(&sColorSpaceOnce, ^{
        sCachedColorSpace = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
        if (!sCachedColorSpace) sCachedColorSpace = CGColorSpaceCreateDeviceRGB();
    });
    CGContextRef ctx = CGBitmapContextCreate(
        base,
        w,
        h,
        8,
        bpr,
        sCachedColorSpace,
        (CGBitmapInfo)(kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst)
    );
    if (!ctx) {
        CVPixelBufferUnlockBaseAddress(pb, 0);
        CVPixelBufferRelease(pb);
        return NULL;
    }
    CGContextSetInterpolationQuality(ctx, kCGInterpolationMedium);
    CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h), image);
    CGContextRelease(ctx);
    CVPixelBufferUnlockBaseAddress(pb, 0);
    return pb;
}

@interface IDCaptureController : NSObject <SCStreamOutput, SCStreamDelegate> {
@public
    _Atomic BOOL _stopped;
    _Atomic BOOL _sleeping;
    _Atomic BOOL _paused;
    _Atomic BOOL _lowPower;
    // Bitmask: bit 0 = low-power active, bit 1 = allow display sleep, bit 2 = VT hardware power efficiency
    _Atomic uint32_t _lowPowerFlags;
    _Atomic BOOL _forceNextKeyframe;
    _Atomic BOOL _hasPendingEncode;
    _Atomic BOOL _loggedFirstPb;
    _Atomic uint64_t _generation;
    _Atomic uint32_t _atomicDisplayID;
    // Packed `(width << 32) | height` for torn-free atomic reads from input/cursor threads.
    _Atomic uint64_t _atomicSize;
    // Cached global display bounds populated from `SCDisplay.frame` / `CGDisplayBounds` so mouse
    // injection & cursor polling never drop to 0x0 if CoreGraphics's local cache lags behind WindowServer.
    os_unfair_lock _boundsLock;
    CGRect _scDisplayFrame;
    // Per-capture input state (avoids cross-display data races & state leakage with multiple screens).
    _Atomic BOOL _suppressRightClickTail;
    double _lastInputLocalX;
    double _lastInputLocalY;
    BOOL _hasLastInputPoint;
    double _scrollRemX;
    double _scrollRemY;
    io_connect_t _powerPort;
    IONotificationPortRef _powerNotifyPort;
    io_object_t _powerNotifier;
    _Atomic uint32_t _vtErrorStreak;
    _Atomic uint64_t _lastVtRebuildNs;
    _Atomic uint64_t _lastEncodeNs;
    // Per-capture client-cursor hotspot packed as `((uint64_t)(uint32_t)hotX << 32) | (uint32_t)hotY`
    // so query_cursor never observes a torn (hotX, hotY) pair across cursor shape transitions.
    _Atomic uint64_t _cursorHotPacked;
    _Atomic uint64_t _lastCursorDiagKey;
    _Atomic BOOL _atomicShowCursor;
    _Atomic uint64_t _lastScaleHealNs;
    _Atomic uint32_t _captureTier;
    _Atomic uint32_t _nullPbLogCount;
    _Atomic BOOL _fallbackBusy;
    _Atomic BOOL _windowFallbackActive;
    // Active SCStream capture FPS; focus/ABR FPS drops below this pace raw frames before
    // VTCompressionSession instead of blocking on `[SCStream updateConfiguration:]`.
    _Atomic uint32_t _scConfiguredFps;
    // Set while user is actively resizing a shared single window; freezes frames until 200ms settle.
    _Atomic BOOL _windowResizePending;
}
@property (nonatomic, strong) IDVirtualDisplayWrapper *virtualDisplay;
@property (nonatomic, assign) BOOL useVirtualDisplay;
@property (nonatomic, assign) uint32_t windowID;
@property (nonatomic, assign) uint32_t lastWindowLogW;
@property (nonatomic, assign) uint32_t lastWindowLogH;
@property (nonatomic, assign) double lastWindowScaleFactor;
@property (nonatomic, assign) uint64_t windowFreezeStartNs;
@property (nonatomic, assign) uint64_t lastWindowReconfigNs;
@property (nonatomic, assign) uint64_t windowResizeSeq;
@property (nonatomic, assign) uint64_t lastWindowOptionAllNs;
@property (nonatomic, assign) BOOL windowScaleRebuildPending;
@property (nonatomic, assign) CGRect lastWindowContentRect;
@property (nonatomic, assign) uint32_t windowMissingChecks;
@property (nonatomic, strong) dispatch_source_t windowResizeTimer;
@property (nonatomic, assign) uint32_t requestedLogicalW;
@property (nonatomic, assign) uint32_t requestedLogicalH;
@property (nonatomic, assign) uint32_t displaySerial;
@property (nonatomic, copy) NSString *displayName;
@property (nonatomic, assign) CGDirectDisplayID displayID;
// Actual encoded video pixel dimensions (sent in H.264 stream & used for touch/cursor scaling).
@property (nonatomic, assign) uint32_t encWidth;
@property (nonatomic, assign) uint32_t encHeight;
@property (nonatomic, assign) uint32_t lastModePixW;
@property (nonatomic, assign) uint32_t lastModePixH;
@property (nonatomic, assign) uint32_t modeCheckCounter;
@property (nonatomic, assign) uint32_t hiDPI;
@property (nonatomic, assign) uint32_t maxPixelEdge;
@property (nonatomic, assign) uint32_t fps;
@property (nonatomic, assign) uint32_t bitrateMbps;
@property (nonatomic, assign) BOOL showCursor;
@property (nonatomic, assign) BOOL allIntra;
@property (nonatomic, assign) IDFrameCallback callback;
@property (nonatomic, assign) void *callbackCtx;
// Serial queue for ScreenCaptureKit sample buffers, VT encoding, and flush/refine timers.
@property (nonatomic, strong) dispatch_queue_t queue;
// Separate serial queue for SCStream start/stop/reconfigure lifecycle (never deadlocks self.queue).
@property (nonatomic, strong) dispatch_queue_t lifecycleQueue;
@property (nonatomic, assign) VTCompressionSessionRef vtSession;
@property (nonatomic, assign) VTCompressionSessionRef refineVtSession;
@property (nonatomic, strong) id lastPixelBuffer;
@property (nonatomic, strong) SCStream *scStream API_AVAILABLE(macos(12.3));
@property (nonatomic, assign) int64_t frameIndex;
@property (nonatomic, assign) int64_t lastPts90k;
@property (nonatomic, assign) BOOL needsRefine;
@property (nonatomic, assign) IOPMAssertionID sleepAssertionID;
@property (nonatomic, assign) IOPMAssertionID systemSleepAssertionID;
@property (nonatomic, strong) dispatch_source_t flushTimer;
@property (nonatomic, strong) dispatch_source_t refineTimer;
@property (nonatomic, strong) NSThread *unlockObserverThread;
@property (nonatomic, assign) CFRunLoopRef unlockRunLoop;
@property (nonatomic, strong) id cgDisplayStream;
@property (nonatomic, strong) dispatch_source_t fallbackPollTimer;
@property (nonatomic, strong) id fallbackScFilter;
@property (nonatomic, strong) id fallbackScConfig;
@property (nonatomic, assign) uint32_t fallbackWidth;
@property (nonatomic, assign) uint32_t fallbackHeight;
- (void)queryDisplayLogicalWidth:(uint32_t *)outLogW
                   logicalHeight:(uint32_t *)outLogH
                      pixelWidth:(uint32_t *)outPixW
                     pixelHeight:(uint32_t *)outPixH;
- (void)handleVTEncodeFailure:(OSStatus)status isRefine:(BOOL)isRefine;
- (SCStreamConfiguration *)buildSCStreamConfigWithWidth:(uint32_t)cfgW
                                                 height:(uint32_t)cfgH
                                                    fps:(uint32_t)fps
                                                scFrame:(CGRect)scFrame
                                                   tier:(uint32_t)tier API_AVAILABLE(macos(12.3));
- (void)scheduleCaptureRestartAfterMs:(int64_t)delayMs targetW:(uint32_t)targetW targetH:(uint32_t)targetH attempt:(int)attempt;
- (void)processFallbackPixelBuffer:(CVPixelBufferRef)pb sourceTag:(const char *)sourceTag;
- (void)startFallbackPollLockedWithFilter:(id)filter config:(id)cfg width:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps;
- (BOOL)startCoreGraphicsFallbackLockedWithFilter:(id)filter config:(id)cfg width:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps showCursor:(BOOL)showCursor;
- (BOOL)ensureVirtualDisplayOnlineForceRecreate:(BOOL)forceRecreate;
- (void)notifyCaptureEndedLocked;
- (BOOL)updateStreamFps:(uint32_t)fps bitrateMbps:(uint32_t)bitrateMbps maxPixelEdge:(uint32_t)maxPixelEdge;
@end

@interface IDSCStartAttemptState : NSObject {
@public
    _Atomic BOOL _timedOut;
}
@property (nonatomic, strong) dispatch_semaphore_t sem;
@property (nonatomic, assign) BOOL ok;
@property (nonatomic, assign) BOOL displayMissing;
@property (nonatomic, assign) BOOL permissionDenied;
@property (nonatomic, assign) BOOL wantCgFallback;
@property (nonatomic, strong) id fallbackFilter;
@property (nonatomic, strong) id fallbackCfg;
@property (nonatomic, assign) uint32_t fallbackW;
@property (nonatomic, assign) uint32_t fallbackH;
@property (nonatomic, assign) BOOL fallbackCursor;
@end

@implementation IDSCStartAttemptState
@end

static inline BOOL id_ctrl_is_inactive(IDCaptureController *ctrl) {
    return !ctrl
        || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)
        || atomic_load_explicit(&ctrl->_sleeping, memory_order_acquire)
        || atomic_load_explicit(&ctrl->_paused, memory_order_acquire);
}

static inline BOOL id_ctrl_is_inactive_or_stale(IDCaptureController *ctrl, uint64_t expectedGen) {
    return id_ctrl_is_inactive(ctrl)
        || atomic_load_explicit(&ctrl->_generation, memory_order_acquire) != expectedGen;
}

static inline BOOL id_ctrl_stopped_or_sleeping(IDCaptureController *ctrl) {
    return !ctrl
        || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)
        || atomic_load_explicit(&ctrl->_sleeping, memory_order_acquire);
}

static inline BOOL id_ctrl_can_continue_restart(IDCaptureController *ctrl, uint64_t expectedGen) {
    return !id_ctrl_stopped_or_sleeping(ctrl)
        && atomic_load_explicit(&ctrl->_generation, memory_order_acquire) == expectedGen;
}

// Polls up to `maxAttempts * 40ms` for WindowServer to commit a virtual display mode.
// Returns 1 if matched, 0 if timed out, -1 if aborted due to controller stop or generation change.
static int id_ctrl_wait_vd_mode(
    IDCaptureController *ctrl,
    IDVirtualDisplayWrapper *vd,
    uint32_t logW,
    uint32_t logH,
    int maxAttempts,
    uint32_t reselectMask,
    uint64_t expectedGen,
    BOOL checkStopped
) {
    uint32_t expectedW = (logW * ctrl.hiDPI) & ~1u;
    uint32_t expectedH = (logH * ctrl.hiDPI) & ~1u;
    BOOL modeSelected = vd.lastModeMatchedExact;
    for (int i = 0; i < maxAttempts; i++) {
        if (checkStopped && atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) {
            return -1;
        }
        if (expectedGen != 0 && atomic_load_explicit(&ctrl->_generation, memory_order_acquire) != expectedGen) {
            return -1;
        }
        if (!modeSelected && i < 32 && ((reselectMask & (1u << i)) != 0)) {
            modeSelected = [vd selectMatchingCGDisplayModeLogicalW:logW logicalH:logH];
        }
        usleep(40000);
        uint32_t mlw = 0, mlh = 0, mpw = 0, mph = 0;
        [ctrl queryDisplayLogicalWidth:&mlw logicalHeight:&mlh pixelWidth:&mpw pixelHeight:&mph];
        CGRect curBounds = CGDisplayBounds(ctrl.displayID);
        uint32_t bw = (uint32_t)llround(curBounds.size.width);
        uint32_t bh = (uint32_t)llround(curBounds.size.height);
        BOOL exactMode = (mlw == logW && mlh == logH && mpw == expectedW && mph == expectedH);
        BOOL boundsMatch = (modeSelected && bw == logW && bh == logH);
        if (exactMode || boundsMatch) {
            return 1;
        }
    }
    return 0;
}

static BOOL id_is_screen_locked(void) {
    CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
    if (!dict) return NO;
    BOOL locked = NO;
    CFTypeRef val = CFDictionaryGetValue(dict, CFSTR("CGSSessionScreenIsLocked"));
    if (val && CFGetTypeID(val) == CFBooleanGetTypeID()) {
        locked = CFBooleanGetValue((CFBooleanRef)val);
    }
    CFRelease(dict);
    return locked;
}

// Safely obtain a contiguous view of the CMBlockBuffer.
// VideoToolbox frequently returns multi-segment (non-contiguous) CMBlockBuffers for large
// high-detail desktop I-frames; passing NULL for lengthAtOffsetOut and reading up to totalLen
// would read past the first segment into unrelated memory and corrupt the H.264 bitstream.
static BOOL id_vt_block_buffer_contiguous(
    CMBlockBufferRef dataBuf,
    char **outPtr,
    size_t *outLen,
    NSMutableData * __autoreleasing *outCopy
) {
    size_t lengthAtOffset = 0;
    size_t totalLen = 0;
    char *rawPtr = NULL;
    if (CMBlockBufferGetDataPointer(dataBuf, 0, &lengthAtOffset, &totalLen, &rawPtr) != kCMBlockBufferNoErr
        || !rawPtr
        || totalLen == 0) {
        return NO;
    }
    if (lengthAtOffset < totalLen) {
        NSMutableData *copy = [NSMutableData dataWithLength:totalLen];
        if (!copy || CMBlockBufferCopyDataBytes(dataBuf, 0, totalLen, copy.mutableBytes) != kCMBlockBufferNoErr) {
            return NO;
        }
        *outCopy = copy;
        rawPtr = (char *)copy.mutableBytes;
    }
    *outPtr = rawPtr;
    *outLen = totalLen;
    return YES;
}

// Single-pass scan: count VCL bytes (allowing NAL type 5 IDR and NAL type 1 P-slice in IPPP mode)
// and verify whether this frame is an IDR keyframe before allocating a single output buffer.
static BOOL id_vt_scan_avcc_vcl(
    const char *rawPtr,
    size_t totalLen,
    BOOL allIntra,
    BOOL isRefineFrame,
    BOOL *outHasIDR,
    BOOL *outHasP,
    size_t *outVclLen
) {
    BOOL hasIDR = NO;
    BOOL hasP = NO;
    size_t vclOutLen = 0;
    size_t offset = 0;
    while (offset + 4 <= totalLen) {
        uint32_t nalLen = 0;
        memcpy(&nalLen, rawPtr + offset, 4);
        nalLen = CFSwapInt32BigToHost(nalLen);
        offset += 4;
        if (nalLen == 0 || offset + nalLen > totalLen) {
            id_diag_log("vt_drop", @"reason=bad_nal_len refine=%d offset=%zu nalLen=%u totalLen=%zu", isRefineFrame ? 1 : 0, offset, nalLen, totalLen);
            return NO;
        }
        uint8_t nalType = ((uint8_t)rawPtr[offset]) & 0x1F;
        if (nalType == 5) {
            hasIDR = YES;
            vclOutLen += 4 + nalLen;
        } else if (nalType == 1 && !allIntra) {
            hasP = YES;
            vclOutLen += 4 + nalLen;
        }
        offset += nalLen;
    }
    if ((!hasIDR && !hasP) || vclOutLen == 0) {
        id_diag_log("vt_drop", @"reason=no_vcl refine=%d totalLen=%zu", isRefineFrame ? 1 : 0, totalLen);
        return NO;
    }
    *outHasIDR = hasIDR;
    *outHasP = hasP;
    *outVclLen = vclOutLen;
    return YES;
}

static BOOL id_vt_measure_h264_ps(
    CMFormatDescriptionRef fmt,
    BOOL isRefineFrame,
    size_t *outPsCount,
    size_t *outPsLen
) {
    size_t psCount = 0;
    size_t psOutLen = 0;
    BOOL hasSPS = NO;
    BOOL hasPPS = NO;
    if (fmt) {
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, NULL, NULL, &psCount, NULL);
        for (size_t i = 0; i < psCount; i++) {
            const uint8_t *psPtr = NULL;
            size_t psLen = 0;
            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &psPtr, &psLen, NULL, NULL) == noErr
                && psPtr && psLen > 0) {
                uint8_t psType = psPtr[0] & 0x1F;
                if (psType == 7) hasSPS = YES;
                if (psType == 8) hasPPS = YES;
                psOutLen += 4 + psLen;
            }
        }
    }
    if (!hasSPS || !hasPPS) {
        id_diag_log("vt_drop", @"reason=missing_ps refine=%d sps=%d pps=%d", isRefineFrame ? 1 : 0, hasSPS ? 1 : 0, hasPPS ? 1 : 0);
        return NO;
    }
    *outPsCount = psCount;
    *outPsLen = psOutLen;
    return YES;
}

// Single allocation & single write pass for SPS + PPS (on IDR) + VCL slices.
static NSMutableData *id_vt_build_annexb_frame(
    const char *rawPtr,
    size_t totalLen,
    BOOL allIntra,
    BOOL hasIDR,
    CMFormatDescriptionRef fmt,
    size_t psCount,
    size_t totalCapacity
) {
    NSMutableData *annexB = [NSMutableData dataWithCapacity:totalCapacity];
    if (hasIDR && fmt) {
        for (size_t i = 0; i < psCount; i++) {
            const uint8_t *psPtr = NULL;
            size_t psLen = 0;
            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &psPtr, &psLen, NULL, NULL) == noErr
                && psPtr && psLen > 0) {
                [annexB appendBytes:kAnnexBStartCode length:4];
                [annexB appendBytes:psPtr length:psLen];
            }
        }
    }
    size_t offset = 0;
    while (offset + 4 <= totalLen) {
        uint32_t nalLen = 0;
        memcpy(&nalLen, rawPtr + offset, 4);
        nalLen = CFSwapInt32BigToHost(nalLen);
        offset += 4;
        uint8_t nalType = ((uint8_t)rawPtr[offset]) & 0x1F;
        if (nalType == 5 || (nalType == 1 && !allIntra)) {
            [annexB appendBytes:kAnnexBStartCode length:4];
            [annexB appendBytes:(rawPtr + offset) length:nalLen];
        }
        offset += nalLen;
    }
    return annexB;
}

static void id_vt_deliver_annexb(
    IDCaptureController *ctrl,
    CMFormatDescriptionRef fmt,
    NSData *annexB,
    BOOL hasIDR,
    BOOL isRefineFrame,
    BOOL nonContig
) {
    if (annexB.length == 0) return;
    uint64_t packed = atomic_load_explicit(&ctrl->_atomicSize, memory_order_acquire);
    uint32_t w = (uint32_t)(packed >> 32);
    uint32_t h = (uint32_t)(packed & 0xFFFFFFFFu);
    if (fmt) {
        CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(fmt);
        if (dims.width > 0 && dims.height > 0) {
            w = (uint32_t)dims.width;
            h = (uint32_t)dims.height;
            uint64_t nextPacked = (((uint64_t)w) << 32) | (uint64_t)h;
            atomic_store_explicit(&ctrl->_atomicSize, nextPacked, memory_order_release);
        }
    }
    if (isRefineFrame) {
        id_diag_log("vt_refine_emitted", @"dims=%ux%u bytes=%zu nonContig=%d", w, h, (size_t)annexB.length, nonContig ? 1 : 0);
    }
    IDFrameCallback cb = ctrl.callback;
    void *ctx = ctrl.callbackCtx;
    if (cb && !atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) {
        cb(ctx, w, h, w * 4, hasIDR ? 1 : 0, (const uint8_t *)annexB.bytes, (size_t)annexB.length);
    }
}

static void vt_output_callback(
    void *outputCallbackRefCon,
    void *sourceFrameRefCon,
    OSStatus status,
    VTEncodeInfoFlags infoFlags,
    CMSampleBufferRef sampleBuffer
) {
    @autoreleasepool {
        (void)infoFlags;
        BOOL isRefineFrame = (sourceFrameRefCon != NULL);
        IDCaptureController *ctrl = (__bridge IDCaptureController *)outputCallbackRefCon;
        if (status != noErr || !sampleBuffer || !CMSampleBufferDataIsReady(sampleBuffer)) {
            id_diag_log("vt_drop", @"reason=status status=%d refine=%d ready=%d", (int)status, isRefineFrame ? 1 : 0, sampleBuffer ? (int)CMSampleBufferDataIsReady(sampleBuffer) : 0);
            if (ctrl && status != noErr) {
                [ctrl handleVTEncodeFailure:status isRefine:isRefineFrame];
            }
            return;
        }
        if (!ctrl || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire) || !ctrl.callback) return;
        atomic_store_explicit(&ctrl->_vtErrorStreak, 0, memory_order_release);
        if (!isRefineFrame) {
            atomic_store_explicit(&ctrl->_hasPendingEncode, NO, memory_order_release);
        }

        CMBlockBufferRef dataBuf = CMSampleBufferGetDataBuffer(sampleBuffer);
        if (!dataBuf) return;

        char *rawPtr = NULL;
        size_t totalLen = 0;
        NSMutableData *contiguousCopy = nil;
        if (!id_vt_block_buffer_contiguous(dataBuf, &rawPtr, &totalLen, &contiguousCopy)) return;

        BOOL hasIDR = NO;
        BOOL hasP = NO;
        size_t vclOutLen = 0;
        if (!id_vt_scan_avcc_vcl(rawPtr, totalLen, ctrl.allIntra, isRefineFrame, &hasIDR, &hasP, &vclOutLen)) return;

        CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
        size_t psCount = 0;
        size_t psOutLen = 0;
        if (hasIDR && !id_vt_measure_h264_ps(fmt, isRefineFrame, &psCount, &psOutLen)) return;

        NSMutableData *annexB = id_vt_build_annexb_frame(rawPtr, totalLen, ctrl.allIntra, hasIDR, fmt, psCount, psOutLen + vclOutLen);
        id_vt_deliver_annexb(ctrl, fmt, annexB, hasIDR, isRefineFrame, contiguousCopy != nil);
    }
}

static void capture_power_callback(void *refCon, io_service_t service, natural_t messageType, void *messageArgument);

// Give sub-60fps targets ~8% VSync phase-slip headroom so e.g. 30fps (30.67ms) locks cleanly onto
// every 2nd 60Hz VSync (33.33ms) instead of slipping to the 3rd VSync (50ms / 20fps) during motion.
static inline CMTime id_sc_min_frame_interval(uint32_t fps) {
    uint32_t f = fps > 0 ? fps : 30;
    if (f >= 60) {
        return CMTimeMake(1, (int32_t)f);
    }
    return CMTimeMake(92, (int32_t)(f * 100));
}

@implementation IDCaptureController

- (SCStreamConfiguration *)buildSCStreamConfigWithWidth:(uint32_t)cfgW
                                                 height:(uint32_t)cfgH
                                                    fps:(uint32_t)fps
                                                scFrame:(CGRect)scFrame
                                                   tier:(uint32_t)tier API_AVAILABLE(macos(12.3)) {
    BOOL isSingleWindow = (self.windowID != 0);
    SCStreamConfiguration *cfg = [SCStreamConfiguration new];
    cfg.width = cfgW;
    cfg.height = cfgH;
    cfg.scalesToFit = YES;
    if (isSingleWindow) {
        if ([cfg respondsToSelector:NSSelectorFromString(@"setPreservesAspectRatio:")]) {
            [cfg setValue:@(YES) forKey:@"preservesAspectRatio"];
        }
        if ([cfg respondsToSelector:NSSelectorFromString(@"setIgnoreShadowsSingleWindow:")]) {
            [cfg setValue:@(YES) forKey:@"ignoreShadowsSingleWindow"];
        }
        if ([cfg respondsToSelector:NSSelectorFromString(@"setIncludeChildWindows:")]) {
            [cfg setValue:@(NO) forKey:@"includeChildWindows"];
        }
    }
    cfg.showsCursor = atomic_load_explicit(&self->_atomicShowCursor, memory_order_acquire);
    if (tier == 0) {
        // Tier 0: native NV12 + matched backing resolution (62.5% less bandwidth on Apple Silicon).
        id_configure_sc_capture_resolution(cfg, isSingleWindow, cfgW, cfgH, scFrame);
        cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
        cfg.colorSpaceName = kCGColorSpaceSRGB;
        cfg.colorMatrix = kCVImageBufferYCbCrMatrix_ITU_R_709_2;
    } else {
        // Tier 1/2: minimal 32BGRA config for Intel/AMD GPU ScreenCaptureKit compatibility;
        // keep captureResolution matched on single windows so 1x hiDPI never clips to 1/4 quadrant.
        if (isSingleWindow) {
            id_configure_sc_capture_resolution(cfg, YES, cfgW, cfgH, scFrame);
        }
        cfg.pixelFormat = kCVPixelFormatType_32BGRA;
    }
    cfg.minimumFrameInterval = id_sc_min_frame_interval(fps);
    cfg.queueDepth = 4;
    return cfg;
}

- (void)queryDisplayLogicalWidth:(uint32_t *)outLogW
                   logicalHeight:(uint32_t *)outLogH
                      pixelWidth:(uint32_t *)outPixW
                     pixelHeight:(uint32_t *)outPixH {
    uint32_t lw = 0, lh = 0, pw = 0, ph = 0;
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(self.displayID);
    if (mode) {
        lw = (uint32_t)CGDisplayModeGetWidth(mode);
        lh = (uint32_t)CGDisplayModeGetHeight(mode);
        pw = (uint32_t)CGDisplayModeGetPixelWidth(mode);
        ph = (uint32_t)CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
    }
    if (outLogW) *outLogW = lw & ~1u;
    if (outLogH) *outLogH = lh & ~1u;
    if (outPixW) *outPixW = pw & ~1u;
    if (outPixH) *outPixH = ph & ~1u;
}

static NSDictionary *id_copy_window_info_by_id_ex(uint32_t windowID, BOOL allowOptionAll) {
    if (windowID == 0) return nil;
    CFArrayRef arr = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, (CGWindowID)windowID);
    if (arr) {
        if (CFArrayGetCount(arr) > 0) {
            NSDictionary *info = (__bridge NSDictionary *)CFArrayGetValueAtIndex(arr, 0);
            NSDictionary *copy = [info copy];
            CFRelease(arr);
            return copy;
        }
        CFRelease(arr);
    }
    if (!allowOptionAll) return nil;
    // Off-space / hidden windows may be omitted by `OptionIncludingWindow` even though they
    // appear in `OptionAll` (used by `id_macos_list_shareable_windows`). Fall back to `OptionAll`
    // so every window listed in the UI can be resolved consistently.
    CFArrayRef allArr = CGWindowListCopyWindowInfo(
        kCGWindowListOptionAll | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (!allArr) return nil;
    NSDictionary *matched = nil;
    CFIndex count = CFArrayGetCount(allArr);
    for (CFIndex i = 0; i < count; i++) {
        NSDictionary *info = (__bridge NSDictionary *)CFArrayGetValueAtIndex(allArr, i);
        NSNumber *widNum = info[(id)kCGWindowNumber];
        if (widNum && widNum.unsignedIntValue == windowID) {
            matched = [info copy];
            break;
        }
    }
    CFRelease(allArr);
    return matched;
}

static NSDictionary *id_copy_window_info_by_id(uint32_t windowID) {
    return id_copy_window_info_by_id_ex(windowID, YES);
}

static BOOL id_is_skipped_shareable_window(NSString *owner, NSString *title) {
    static NSSet<NSString *> *skipOwners = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        skipOwners = [NSSet setWithArray:@[
            @"Window Server",
            @"WindowManager",
            @"Dock",
            @"SystemUIServer",
            @"Control Center",
            @"Spotlight",
            @"Notification Center",
            @"loginwindow",
            @"Wallpaper",
            @"ScreenSaverEngine",
            @"Open and Save Panel Service",
            @"UniversalControl",
            @"TextInputMenuAgent",
            @"HazeOver"
        ]];
    });
    if ([skipOwners containsObject:owner]) return YES;
    if (title.length > 0
        && ([title isEqualToString:@"Gesture Blocking Overlay"]
            || [title isEqualToString:@"Menubar"])) {
        return YES;
    }
    return NO;
}

static BOOL id_query_window_bounds_ex(uint32_t windowID, CGRect *outBounds, BOOL allowOptionAll) {
    if (windowID == 0 || !outBounds) return NO;
    NSDictionary *info = id_copy_window_info_by_id_ex(windowID, allowOptionAll);
    if (!info) return NO;
    CFDictionaryRef bDict = (__bridge CFDictionaryRef)info[(id)kCGWindowBounds];
    if (bDict && CGRectMakeWithDictionaryRepresentation(bDict, outBounds)) {
        return (outBounds->size.width >= 64.0 && outBounds->size.height >= 64.0);
    }
    return NO;
}

static BOOL id_query_window_bounds(uint32_t windowID, CGRect *outBounds) {
    return id_query_window_bounds_ex(windowID, outBounds, YES);
}

static double id_window_backing_scale(CGRect winBounds) {
    CGDirectDisplayID did = CGMainDisplayID();
    if (winBounds.size.width >= 1.0 && winBounds.size.height >= 1.0) {
        CGPoint center = CGPointMake(CGRectGetMidX(winBounds), CGRectGetMidY(winBounds));
        CGDirectDisplayID hits[1] = {0};
        uint32_t count = 0;
        if (CGGetDisplaysWithPoint(center, 1, hits, &count) == kCGErrorSuccess && count > 0 && hits[0] != 0) {
            did = hits[0];
        }
    }
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(did);
    if (!mode) return 1.0;
    size_t logW = CGDisplayModeGetWidth(mode);
    size_t pixW = CGDisplayModeGetPixelWidth(mode);
    CGDisplayModeRelease(mode);
    if (logW == 0 || pixW == 0) return 1.0;
    double scale = (double)pixW / (double)logW;
    if (scale < 1.0) scale = 1.0;
    if (scale > 2.0) scale = 2.0;
    return scale;
}

static double id_window_effective_scale(double observedScale, CGRect winBounds, uint32_t hiDPI) {
    if (hiDPI <= 1) return 1.0;
    double scale = observedScale >= 0.75 ? observedScale : id_window_backing_scale(winBounds);
    if (scale < 1.0) scale = 1.0;
    if (scale > 2.0) scale = 2.0;
    return scale;
}

static void id_compute_window_capture_pixels(
    uint32_t *outW,
    uint32_t *outH,
    uint32_t logicalW,
    uint32_t logicalH,
    double scale,
    uint32_t maxPixelEdge
) {
    uint32_t lw = logicalW >= 64 ? (logicalW & ~1u) : 640u;
    uint32_t lh = logicalH >= 64 ? (logicalH & ~1u) : 480u;
    if (scale < 1.0) scale = 1.0;
    if (scale > 2.0) scale = 2.0;
    uint32_t targetW = MAX(128u, ((uint32_t)llround((double)lw * scale)) & ~1u);
    uint32_t targetH = MAX(96u, ((uint32_t)llround((double)lh * scale)) & ~1u);
    clamp_encoded_dimensions_min(&targetW, &targetH, maxPixelEdge, 128u, 96u);
    if (outW) *outW = targetW;
    if (outH) *outH = targetH;
}

static void id_configure_sc_capture_resolution(
    id cfg,
    BOOL isSingleWindow,
    uint32_t cfgW,
    uint32_t cfgH,
    CGRect scFrame
) {
    if (!cfg || ![cfg respondsToSelector:NSSelectorFromString(@"setCaptureResolution:")]) {
        return;
    }
    if (!isSingleWindow) {
        // Displays: SCCaptureResolutionBest (1) preserves crisp Retina capture.
        [cfg setValue:@(1) forKey:@"captureResolution"];
        return;
    }
    // Single windows: match captureResolution to the requested pixel scale so macOS 14+
    // ScreenCaptureKit never mismatches a 2x Best backing render against a 1x CVPixelBuffer
    // (or vice versa), which otherwise clips/pads the window into the top-left 1/4 quadrant.
    if (scFrame.size.width >= 64.0 && scFrame.size.height >= 64.0) {
        uint32_t logW = (uint32_t)llround(scFrame.size.width);
        uint32_t logH = (uint32_t)llround(scFrame.size.height);
        if (cfgW <= logW + 2 && cfgH <= logH + 2) {
            // SCCaptureResolutionNominal (2) = 1x logical backing.
            [cfg setValue:@(2) forKey:@"captureResolution"];
            return;
        }
    }
    [cfg setValue:@(1) forKey:@"captureResolution"];
}

- (void)computeCapturePixelWidth:(uint32_t *)outW
                          height:(uint32_t *)outH
                    logicalWidth:(uint32_t)logicalW
                   logicalHeight:(uint32_t)logicalH {
    if (self.windowID != 0) {
        CGRect winBounds = CGRectZero;
        uint32_t lw = logicalW >= 64 ? logicalW : 640;
        uint32_t lh = logicalH >= 64 ? logicalH : 480;
        if (id_query_window_bounds(self.windowID, &winBounds)) {
            uint32_t bw = ((uint32_t)llround(winBounds.size.width)) & ~1u;
            uint32_t bh = ((uint32_t)llround(winBounds.size.height)) & ~1u;
            if (bw >= 64 && bh >= 64) {
                lw = bw;
                lh = bh;
            }
        }
        // Respect `self.hiDPI` (1x = logical size with SCCaptureResolutionNominal; 2x = display
        // Retina backing scale, still clamped to 1x on non-Retina external displays).
        double scale = id_window_effective_scale(self.lastWindowScaleFactor, winBounds, self.hiDPI);
        id_compute_window_capture_pixels(outW, outH, lw, lh, scale, self.maxPixelEdge);
        return;
    }

    uint32_t modeLogW = 0, modeLogH = 0, modeW = 0, modeH = 0;
    [self queryDisplayLogicalWidth:&modeLogW logicalHeight:&modeLogH pixelWidth:&modeW pixelHeight:&modeH];

    uint32_t scale = self.hiDPI >= 2 ? 2 : 1;
    uint32_t targetW = (logicalW * scale) & ~1u;
    uint32_t targetH = (logicalH * scale) & ~1u;

    if (self.virtualDisplay && modeW >= 320 && modeH >= 240) {
        // Use WindowServer's backing pixel size ONLY when it matches the requested logical geometry;
        // otherwise keep the explicitly requested backing size so a slow WindowServer transition
        // never locks us onto stale pre-switch dimensions.
        if (modeLogW == logicalW && modeLogH == logicalH) {
            targetW = modeW;
            targetH = modeH;
        }
    } else if (!self.virtualDisplay && modeW >= 320 && modeH >= 240) {
        // In mirror/main mode, ALWAYS preserve the physical display's native aspect ratio
        // while fitting inside targetW x targetH (and never exceeding physical modeW x modeH).
        uint32_t boundW = MIN(targetW, modeW);
        uint32_t boundH = MIN(targetH, modeH);
        double rx = (double)boundW / (double)modeW;
        double ry = (double)boundH / (double)modeH;
        double r = MIN(rx, ry);
        targetW = ((uint32_t)llround((double)modeW * r)) & ~1u;
        targetH = ((uint32_t)llround((double)modeH * r)) & ~1u;
        if (targetW < 320) targetW = 320;
        if (targetH < 240) targetH = 240;
    }

    clamp_encoded_dimensions(&targetW, &targetH, self.maxPixelEdge);

    self.lastModePixW = modeW;
    self.lastModePixH = modeH;
    if (outW) *outW = targetW;
    if (outH) *outH = targetH;
}

- (void)releaseLastPixelBuffer {
    self.lastPixelBuffer = nil;
    self.needsRefine = NO;
}

- (void)destroyEncoders {
    [self releaseLastPixelBuffer];
    if (self.vtSession) {
        VTCompressionSessionCompleteFrames(self.vtSession, kCMTimeInvalid);
        VTCompressionSessionInvalidate(self.vtSession);
        CFRelease(self.vtSession);
        self.vtSession = NULL;
    }
    if (self.refineVtSession) {
        VTCompressionSessionCompleteFrames(self.refineVtSession, kCMTimeInvalid);
        VTCompressionSessionInvalidate(self.refineVtSession);
        CFRelease(self.refineVtSession);
        self.refineVtSession = NULL;
    }
}

- (VTCompressionSessionRef)buildVTSessionWidth:(uint32_t)w height:(uint32_t)h highQualityRefine:(BOOL)isRefine {
    // Do NOT enable EnableLowLatencyRateControl here: on Apple Silicon VideoToolbox it can
    // conflict with AllowTemporalCompression=false and emit non-IDR P-frames, causing permanent
    // corruption whenever a frame is overwritten.
    NSDictionary *encoderSpec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
    };
    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault,
        (int32_t)w,
        (int32_t)h,
        kCMVideoCodecType_H264,
        (__bridge CFDictionaryRef)encoderSpec,
        NULL,
        NULL,
        vt_output_callback,
        (__bridge void *)self,
        &session
    );
    if (st != noErr || !session) {
        return NULL;
    }

    // Main Profile + CABAC gives ~15-25% higher sharpness/efficiency than Baseline CAVLC at the
    // same intra-only bitrate while remaining universally supported by iOS 12 A7 VTDecompressionSession
    // and all desktop/mobile MSE browsers.
    OSStatus profSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Main_AutoLevel);
    if (profSt == noErr) {
        VTSessionSetProperty(session, kVTCompressionPropertyKey_H264EntropyMode, kVTH264EntropyMode_CABAC);
    } else {
        VTSessionSetProperty(session, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Baseline_AutoLevel);
        VTSessionSetProperty(session, kVTCompressionPropertyKey_H264EntropyMode, kVTH264EntropyMode_CAVLC);
    }
    BOOL temporal = !self.allIntra && !isRefine;
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowTemporalCompression, temporal ? kCFBooleanTrue : kCFBooleanFalse);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    // CRITICAL: On Apple Silicon, RealTime=true overrides Quality with VT's real-time rate controller.
    // Keep RealTime=true for the motion encoder, and RealTime=false for the idle settle-refine encoder
    // (only used in legacy all-intra mode).
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, isRefine ? kCFBooleanFalse : kCFBooleanTrue);
    if (!isRefine && (atomic_load_explicit(&_lowPowerFlags, memory_order_acquire) & 4u) != 0) {
        // Hint VideoToolbox / Apple Silicon Media Engine to prefer power-efficient encoding.
        VTSessionSetProperty(session, CFSTR("MaximizePowerEfficiency"), kCFBooleanTrue);
    }

    // Stamp explicit BT.709 / sRGB VUI color metadata so iPad and browsers reproduce desktop colors accurately.
    VTSessionSetProperty(session, kVTCompressionPropertyKey_ColorPrimaries, kCVImageBufferColorPrimaries_ITU_R_709_2);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_TransferFunction, kCVImageBufferTransferFunction_ITU_R_709_2);
    VTSessionSetProperty(session, kVTCompressionPropertyKey_YCbCrMatrix, kCVImageBufferYCbCrMatrix_ITU_R_709_2);

    int32_t fpsVal = (int32_t)(self.fps > 0 ? self.fps : 30);
    // Over reliable lossless TCP (IPPP mode), iPad virtual-display streams use an 8s GOP to avoid
    // periodic Wi-Fi airtime bursts, while host Main-display capture (Web MSE) uses a 2s GOP so
    // mobile/desktop browsers recover and seek smoothly with minimal buffer overhead.
    int32_t maxKeyInterval = temporal
        ? (self.useVirtualDisplay ? MAX(30, fpsVal * 8) : MAX(30, fpsVal * 2))
        : 1;
    OSStatus kiSt = noErr;
    CFNumberRef kiNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &maxKeyInterval);
    if (kiNum) {
        kiSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_MaxKeyFrameInterval, kiNum);
        CFRelease(kiNum);
    }

    // Use identical ExpectedFrameRate so Main_AutoLevel emits a stable SPS level_idc.
    CFNumberRef fpsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fpsVal);
    if (fpsNum) {
        VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, fpsNum);
        CFRelease(fpsNum);
    }

    OSStatus qSt = noErr;
    OSStatus qpSt = noErr;
    OSStatus brSt = noErr;
    OSStatus limitSt = noErr;
    if (isRefine) {
        // Progressive settle-sharpening encoder: encode a single crisp high-quality IDR frame once
        // the screen stops changing (~180ms idle) so small desktop text becomes sharp without
        // emitting 1.7MB+ single-frame bursts on high-res 2560x1920+ wallpapers.
        float qVal = 0.84f;
        CFNumberRef qNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberFloat32Type, &qVal);
        qSt = -1;
        if (qNum) {
            qSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_Quality, qNum);
            CFRelease(qNum);
        }
        int32_t maxQp = 20;
        CFNumberRef qpNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &maxQp);
        if (qpNum) {
            qpSt = VTSessionSetProperty(session, CFSTR("MaxAllowedFrameQP"), qpNum);
            CFRelease(qpNum);
        }
        int64_t refinePeakBytes = 600 * 1024;
        NSArray *refineLimits = @[@(refinePeakBytes), @(1.0)];
        limitSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFArrayRef)refineLimits);
        if (qSt != noErr) {
            int32_t hiBitrate = 36 * 1000000;
            CFNumberRef brNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &hiBitrate);
            if (brNum) {
                brSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_AverageBitRate, brNum);
                CFRelease(brNum);
            }
        }
    } else {
        // Motion encoder: responsive low-latency bitrate with bounded QP so UI text stays legible
        // even during continuous scrolling.
        int32_t bitrate = (int32_t)((self.bitrateMbps > 0 ? self.bitrateMbps : 16) * 1000000);
        CFNumberRef brNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bitrate);
        if (brNum) {
            brSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_AverageBitRate, brNum);
            CFRelease(brNum);
        }
        int64_t peakBytesPerSec = ((int64_t)bitrate / 8) * 3;
        NSArray *dataRateLimits = @[@(peakBytesPerSec), @(1.0)];
        limitSt = VTSessionSetProperty(session, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFArrayRef)dataRateLimits);

        int32_t motionMaxQp = (self.bitrateMbps >= 28) ? 23
                            : (self.bitrateMbps >= 20) ? 25
                            : (self.bitrateMbps >= 12) ? 28
                            : 32;
        CFNumberRef qpNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &motionMaxQp);
        if (qpNum) {
            qpSt = VTSessionSetProperty(session, CFSTR("MaxAllowedFrameQP"), qpNum);
            CFRelease(qpNum);
        }
    }

    OSStatus prepSt = VTCompressionSessionPrepareToEncodeFrames(session);
    id_diag_log(
        "vt_create",
        @"kind=%s dims=%ux%u fps=%d br=%uM profSt=%d kiSt=%d qSt=%d qpSt=%d brSt=%d limitSt=%d prepSt=%d",
        isRefine ? "refine" : "motion",
        w,
        h,
        fpsVal,
        self.bitrateMbps,
        (int)profSt,
        (int)kiSt,
        (int)qSt,
        (int)qpSt,
        (int)brSt,
        (int)limitSt,
        (int)prepSt
    );
    return session;
}

- (BOOL)createEncoderWidth:(uint32_t)w height:(uint32_t)h {
    w = (w & ~1u);
    h = (h & ~1u);
    uint32_t minW = self.windowID != 0 ? 128u : 320u;
    uint32_t minH = self.windowID != 0 ? 96u : 240u;
    if (w < minW || h < minH) return NO;

    [self destroyEncoders];

    VTCompressionSessionRef session = [self buildVTSessionWidth:w height:h highQualityRefine:NO];
    if (!session) {
        return NO;
    }
    self.vtSession = session;
    // Only create a secondary offline refine encoder in legacy all-intra mode when not in low-power mode.
    // In IPPP temporal mode, mixing a second independent VT session's IDR would corrupt the motion
    // session's DPB reference frames; instead the single session emits an on-demand keyframe.
    if (self.allIntra && !atomic_load_explicit(&_lowPower, memory_order_acquire)) {
        self.refineVtSession = [self buildVTSessionWidth:w height:h highQualityRefine:YES];
    } else {
        self.refineVtSession = NULL;
    }
    atomic_store_explicit(&_forceNextKeyframe, YES, memory_order_release);
    self.encWidth = w;
    self.encHeight = h;
    // Only seed `_atomicSize` on initial encoder creation; subsequent ABR/reconfigure updates are
    // published atomically by `vt_output_callback` when the first new-size frame actually emits.
    if (atomic_load_explicit(&_atomicSize, memory_order_acquire) == 0) {
        uint64_t packed = (((uint64_t)w) << 32) | (uint64_t)h;
        atomic_store_explicit(&_atomicSize, packed, memory_order_release);
    }
    return YES;
}

- (void)armIdleFlushTimer {
    if (!self.flushTimer || atomic_load_explicit(&_stopped, memory_order_acquire)) return;
    dispatch_source_set_timer(
        self.flushTimer,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(35 * NSEC_PER_MSEC)),
        DISPATCH_TIME_FOREVER,
        (uint64_t)(5 * NSEC_PER_MSEC)
    );
}

- (void)armRefineTimer {
    if (!self.refineTimer || atomic_load_explicit(&_stopped, memory_order_acquire)) return;
    dispatch_source_set_timer(
        self.refineTimer,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(180 * NSEC_PER_MSEC)),
        DISPATCH_TIME_FOREVER,
        (uint64_t)(20 * NSEC_PER_MSEC)
    );
}

- (void)handleVTEncodeFailure:(OSStatus)status isRefine:(BOOL)isRefine {
    if (atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)) {
        return;
    }
    BOOL fatal = (status == kVTInvalidSessionErr
                  || status == kVTVideoEncoderMalfunctionErr
                  || status == kVTVideoEncoderNotAvailableNowErr);
    uint32_t streak = atomic_fetch_add_explicit(&_vtErrorStreak, 1, memory_order_acq_rel) + 1;
    if (!fatal && streak < 3) {
        return;
    }
    uint64_t now = id_monotonic_ns();
    uint64_t prev = atomic_load_explicit(&_lastVtRebuildNs, memory_order_acquire);
    if (now < prev + (uint64_t)(500ULL * NSEC_PER_MSEC)) {
        return;
    }
    if (!atomic_compare_exchange_strong_explicit(
            &_lastVtRebuildNs, &prev, now, memory_order_acq_rel, memory_order_acquire)) {
        return;
    }
    atomic_store_explicit(&_vtErrorStreak, 0, memory_order_release);
    id_diag_log("vt_rebuild_trigger", @"status=%d refine=%d streak=%u", (int)status, isRefine ? 1 : 0, streak);
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.queue, ^{
        @autoreleasepool {
            IDCaptureController *strongSelf = weakSelf;
            if (!strongSelf
                || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)) {
                return;
            }
            uint64_t packed = atomic_load_explicit(&strongSelf->_atomicSize, memory_order_acquire);
            uint32_t aw = (uint32_t)(packed >> 32);
            uint32_t ah = (uint32_t)(packed & 0xFFFFFFFFu);
            uint32_t w = strongSelf.encWidth >= 320 ? strongSelf.encWidth : aw;
            uint32_t h = strongSelf.encHeight >= 240 ? strongSelf.encHeight : ah;
            if (![strongSelf createEncoderWidth:w height:h]) {
                id_diag_log("vt_rebuild_failed", @"dims=%ux%u", w, h);
                [strongSelf scheduleCaptureRestartAfterMs:1000 targetW:w targetH:h attempt:1];
            }
        }
    });
}

- (void)encodePixelBuffer:(CVPixelBufferRef)pixelBuffer {
    if (atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)
        || atomic_load_explicit(&_paused, memory_order_acquire)
        || !self.vtSession || !pixelBuffer) return;

    static NSDictionary *kForceKeyFrameProps = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        kForceKeyFrameProps = @{
            (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES,
        };
    });

    BOOL needKeyframe = self.allIntra
        || atomic_exchange_explicit(&_forceNextKeyframe, NO, memory_order_acq_rel);

    // Retain the latest pixel buffer (released on pause/stop) so both legacy all-intra refine
    // and IPPP on-demand `request_keyframe()` can emit an instant IDR on a static desktop!
    if ((__bridge CVPixelBufferRef)self.lastPixelBuffer != pixelBuffer) {
        self.lastPixelBuffer = (__bridge id)pixelBuffer;
    }
    if (self.refineVtSession && !atomic_load_explicit(&_lowPower, memory_order_acquire)) {
        self.needsRefine = YES;
        [self armRefineTimer];
    }

    uint32_t effFpsU32 = self.fps > 0 ? self.fps : 30;
    uint32_t scFpsU32 = atomic_load_explicit(&_scConfiguredFps, memory_order_acquire);
    if (!needKeyframe && scFpsU32 > 0 && effFpsU32 < scFpsU32) {
        uint64_t nowNs = id_monotonic_ns();
        uint64_t lastEncNs = atomic_load_explicit(&_lastEncodeNs, memory_order_relaxed);
        // Pace raw frames BEFORE VTCompressionSession (with 10% phase-jitter tolerance) so
        // focus/ABR FPS throttling avoids SCStream `updateConfiguration:` stalls while keeping
        // the encoded IPPP reference chain 100% contiguous.
        uint64_t minIntervalNs = 900000000ULL / (uint64_t)effFpsU32;
        if (lastEncNs > 0 && nowNs >= lastEncNs && (nowNs - lastEncNs) < minIntervalNs) {
            return;
        }
    }

    int32_t effFps = (int32_t)effFpsU32;
    int64_t step90k = 90000 / effFps;
    if (step90k < 1) step90k = 1;
    self.frameIndex++;
    self.lastPts90k += step90k;
    CMTime pts = CMTimeMake(self.lastPts90k, 90000);
    CMTime dur = CMTimeMake(step90k, 90000);
    atomic_store_explicit(&_hasPendingEncode, YES, memory_order_release);
    atomic_store_explicit(&_lastEncodeNs, id_monotonic_ns(), memory_order_release);
    OSStatus encSt = VTCompressionSessionEncodeFrame(
        self.vtSession,
        pixelBuffer,
        pts,
        dur,
        needKeyframe ? (__bridge CFDictionaryRef)kForceKeyFrameProps : NULL,
        NULL,
        NULL
    );
    if (encSt != noErr) {
        id_diag_log("vt_encode_err", @"status=%d", (int)encSt);
        [self handleVTEncodeFailure:encSt isRefine:NO];
        return;
    }
    [self armIdleFlushTimer];
}

// Must only be called on `self.lifecycleQueue`.
- (void)stopScreenCaptureKitLocked {
    if (self.fallbackPollTimer) {
        dispatch_source_cancel(self.fallbackPollTimer);
        self.fallbackPollTimer = nil;
    }
    self.fallbackScFilter = nil;
    self.fallbackScConfig = nil;
    self.fallbackWidth = 0;
    self.fallbackHeight = 0;
    atomic_store_explicit(&_fallbackBusy, NO, memory_order_release);
    atomic_store_explicit(&_windowFallbackActive, NO, memory_order_release);

    if (self.cgDisplayStream) {
        id cgStreamObj = self.cgDisplayStream;
        self.cgDisplayStream = nil;
        IDCGDisplayStreamStopFn stopFn = (IDCGDisplayStreamStopFn)dlsym(RTLD_DEFAULT, "CGDisplayStreamStop");
        if (stopFn) {
            stopFn((__bridge CFTypeRef)cgStreamObj);
        }
    }

    if (@available(macOS 12.3, *)) {
        if (self.scStream) {
            SCStream *stream = self.scStream;
            self.scStream = nil;
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            [stream stopCaptureWithCompletionHandler:^(NSError *err) {
                (void)err;
                dispatch_semaphore_signal(sem);
            }];
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
        }
    }
}

// Called on `self.queue` for Tier-2 fallback frames (CGDisplayStream IOSurface or screenshot poll).
- (void)processFallbackPixelBuffer:(CVPixelBufferRef)pb sourceTag:(const char *)sourceTag {
    if (!pb
        || atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)
        || atomic_load_explicit(&_paused, memory_order_acquire)) {
        return;
    }
    uint32_t pbW = (uint32_t)CVPixelBufferGetWidth(pb) & ~1u;
    uint32_t pbH = (uint32_t)CVPixelBufferGetHeight(pb) & ~1u;
    uint32_t minW = (self.windowID != 0) ? 128u : 320u;
    uint32_t minH = (self.windowID != 0) ? 96u : 240u;
    if (pbW < minW || pbH < minH) return;

    BOOL firstPb = !atomic_exchange_explicit(&_loggedFirstPb, YES, memory_order_acq_rel);
    if (firstPb) {
        id_diag_log(
            "fallback_first_frame",
            @"src=%s displayID=%u pb=%ux%u enc=%ux%u tier=%u",
            sourceTag ?: "unknown",
            self.displayID,
            pbW,
            pbH,
            self.encWidth,
            self.encHeight,
            atomic_load_explicit(&_captureTier, memory_order_acquire)
        );
    }
    if (pbW != self.encWidth || pbH != self.encHeight || !self.vtSession) {
        if (![self createEncoderWidth:pbW height:pbH]) {
            return;
        }
    }
    [self encodePixelBuffer:pb];
}

static CGImageRef id_capture_cg_fallback_image(
    uint32_t targetWinID,
    CGDirectDisplayID targetID,
    IDCGWindowListCreateImageFn cgWinCreateImage,
    IDCGDisplayCreateImageFn cgCreateImage,
    const char **outTag
) {
    if (targetWinID != 0 && cgWinCreateImage) {
        if (outTag) *outTag = "window_cg_image";
        return cgWinCreateImage(
            CGRectNull,
            kCGWindowListOptionIncludingWindow,
            (CGWindowID)targetWinID,
            kCGWindowImageBoundsIgnoreFraming | kCGWindowImageBestResolution
        );
    }
    if (cgCreateImage) {
        if (outTag) *outTag = "cg_image";
        return cgCreateImage(targetID);
    }
    return NULL;
}

static void id_process_fallback_cgimage_sync(
    IDCaptureController *ctrl,
    CGImageRef img,
    uint32_t w,
    uint32_t h,
    const char *sourceTag
) {
    CVPixelBufferRef pb = id_pixel_buffer_from_cgimage(img, w, h);
    CGImageRelease(img);
    if (pb) {
        [ctrl processFallbackPixelBuffer:pb sourceTag:sourceTag];
        CVPixelBufferRelease(pb);
    }
    atomic_store_explicit(&ctrl->_fallbackBusy, NO, memory_order_release);
}

static void id_run_fallback_poll_tick(
    IDCaptureController *strongSelf,
    Class ssCls,
    BOOL canUseSCScreenshot,
    id filter,
    id cfg,
    uint32_t w,
    uint32_t h,
    uint32_t targetWinID,
    CGDirectDisplayID targetID,
    IDCGWindowListCreateImageFn cgWinCreateImage,
    IDCGDisplayCreateImageFn cgCreateImage
) {
    if (canUseSCScreenshot) {
        [(Class<IDSCScreenshotManagerProto>)ssCls captureImageWithFilter:filter
                                                           configuration:cfg
                                                       completionHandler:^(CGImageRef _Nullable img, NSError * _Nullable err) {
            @autoreleasepool {
                if (img) {
                    CGImageRetain(img);
                    const char *tag = (targetWinID != 0 ? "window_sc_screenshot" : "sc_screenshot");
                    dispatch_async(strongSelf.queue, ^{
                        @autoreleasepool {
                            id_process_fallback_cgimage_sync(strongSelf, img, w, h, tag);
                        }
                    });
                    return;
                }
                if (err) {
                    id_diag_log("fallback_sc_screenshot_err", @"windowID=%u err=%@", targetWinID, err.localizedDescription);
                }
                const char *cgTag = "cg_image";
                CGImageRef cgImg = id_capture_cg_fallback_image(targetWinID, targetID, cgWinCreateImage, cgCreateImage, &cgTag);
                if (cgImg) {
                    dispatch_async(strongSelf.queue, ^{
                        @autoreleasepool {
                            id_process_fallback_cgimage_sync(strongSelf, cgImg, w, h, cgTag);
                        }
                    });
                    return;
                }
                atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
            }
        }];
        return;
    }
    const char *cgTag = "cg_image";
    CGImageRef cgImg = id_capture_cg_fallback_image(targetWinID, targetID, cgWinCreateImage, cgCreateImage, &cgTag);
    if (cgImg) {
        id_process_fallback_cgimage_sync(strongSelf, cgImg, w, h, cgTag);
        return;
    }
    atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
}

// Must only be called on `self.lifecycleQueue`.
- (void)startFallbackPollLockedWithFilter:(id)filter config:(id)cfg width:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps {
    if (self.fallbackPollTimer) {
        dispatch_source_cancel(self.fallbackPollTimer);
        self.fallbackPollTimer = nil;
    }
    self.fallbackScFilter = filter;
    self.fallbackScConfig = cfg;
    self.fallbackWidth = w;
    self.fallbackHeight = h;
    atomic_store_explicit(&_fallbackBusy, NO, memory_order_release);
    if (self.windowID != 0) {
        atomic_store_explicit(&_windowFallbackActive, YES, memory_order_release);
    }

    uint32_t pollFps = fps > 0 ? MIN(fps, 30u) : 15u;
    uint64_t intervalNs = (uint64_t)(1000000000ULL / (uint64_t)pollFps);
    CGDirectDisplayID targetID = self.displayID;
    uint32_t targetWinID = self.windowID;
    uint64_t startGen = atomic_load_explicit(&_generation, memory_order_acquire);
    Class ssCls = NSClassFromString(@"SCScreenshotManager");
    BOOL canUseSCScreenshot = (ssCls != Nil && [ssCls respondsToSelector:@selector(captureImageWithFilter:configuration:completionHandler:)] && filter != nil && cfg != nil);
    IDCGDisplayCreateImageFn cgCreateImage = (targetWinID == 0)
        ? (IDCGDisplayCreateImageFn)dlsym(RTLD_DEFAULT, "CGDisplayCreateImage")
        : NULL;
    IDCGWindowListCreateImageFn cgWinCreateImage = (targetWinID != 0)
        ? (IDCGWindowListCreateImageFn)dlsym(RTLD_DEFAULT, "CGWindowListCreateImage")
        : NULL;
    id_diag_log(
        "fallback_poll_start",
        @"displayID=%u windowID=%u size=%ux%u pollFps=%u scScreenshot=%d cgCreateImage=%d cgWinImage=%d",
        targetID,
        targetWinID,
        w,
        h,
        pollFps,
        canUseSCScreenshot ? 1 : 0,
        cgCreateImage != NULL ? 1 : 0,
        cgWinCreateImage != NULL ? 1 : 0
    );

    __weak typeof(self) weakSelf = self;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.queue);
    if (!timer) return;
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 0), intervalNs, intervalNs / 4);
    dispatch_source_set_event_handler(timer, ^{
        @autoreleasepool {
            IDCaptureController *strongSelf = weakSelf;
            if (id_ctrl_is_inactive_or_stale(strongSelf, startGen)) {
                return;
            }
            if (atomic_exchange_explicit(&strongSelf->_fallbackBusy, YES, memory_order_acq_rel)) {
                return;
            }
            id_run_fallback_poll_tick(
                strongSelf,
                ssCls,
                canUseSCScreenshot,
                filter,
                cfg,
                w,
                h,
                targetWinID,
                targetID,
                cgWinCreateImage,
                cgCreateImage
            );
        }
    });
    dispatch_resume(timer);
    self.fallbackPollTimer = timer;
}

// Must only be called on `self.lifecycleQueue`.
- (BOOL)startCoreGraphicsFallbackLockedWithFilter:(id)filter
                                           config:(id)cfg
                                            width:(uint32_t)w
                                           height:(uint32_t)h
                                              fps:(uint32_t)fps
                                       showCursor:(BOOL)showCursor {
    CGDirectDisplayID targetID = self.displayID;
    uint64_t startGen = atomic_load_explicit(&_generation, memory_order_acquire);
    atomic_store_explicit(&_loggedFirstPb, NO, memory_order_release);

    IDCGDisplayStreamCreateWithDispatchQueueFn createFn =
        (IDCGDisplayStreamCreateWithDispatchQueueFn)dlsym(RTLD_DEFAULT, "CGDisplayStreamCreateWithDispatchQueue");
    IDCGDisplayStreamStartFn startFn =
        (IDCGDisplayStreamStartFn)dlsym(RTLD_DEFAULT, "CGDisplayStreamStart");

    if (createFn && startFn) {
        NSMutableDictionary *props = [NSMutableDictionary dictionary];
        CFStringRef *kShowCursor = (CFStringRef *)dlsym(RTLD_DEFAULT, "kCGDisplayStreamShowCursor");
        CFStringRef *kMinFrameTime = (CFStringRef *)dlsym(RTLD_DEFAULT, "kCGDisplayStreamMinimumFrameTime");
        CFStringRef *kQueueDepth = (CFStringRef *)dlsym(RTLD_DEFAULT, "kCGDisplayStreamQueueDepth");
        if (kShowCursor && *kShowCursor) {
            props[(__bridge NSString *)(*kShowCursor)] = @(showCursor);
        }
        if (kMinFrameTime && *kMinFrameTime) {
            double minDt = 1.0 / (double)(fps > 0 ? fps : 30);
            props[(__bridge NSString *)(*kMinFrameTime)] = @(minDt);
        }
        if (kQueueDepth && *kQueueDepth) {
            props[(__bridge NSString *)(*kQueueDepth)] = @(4);
        }

        __weak typeof(self) weakSelf = self;
        CFTypeRef cgStream = createFn(
            targetID,
            (size_t)w,
            (size_t)h,
            (int32_t)kCVPixelFormatType_32BGRA,
            (__bridge CFDictionaryRef)props,
            self.queue,
            ^(int32_t status, uint64_t displayTime, IOSurfaceRef _Nullable frameSurface, void * _Nullable updateRef) {
                (void)displayTime;
                (void)updateRef;
                @autoreleasepool {
                    IDCaptureController *strongSelf = weakSelf;
                    if (!strongSelf
                        || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) != startGen) {
                        return;
                    }
                    if (status != 0 || !frameSurface) return;
                    CVPixelBufferRef pb = NULL;
                    if (CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault, frameSurface, NULL, &pb) == kCVReturnSuccess && pb) {
                        [strongSelf processFallbackPixelBuffer:pb sourceTag:"cg_display_stream"];
                        CVPixelBufferRelease(pb);
                    }
                }
            }
        );
        if (cgStream) {
            id cgStreamObj = CFBridgingRelease(cgStream);
            CGError stErr = startFn((__bridge CFTypeRef)cgStreamObj);
            id_diag_log("cg_stream_start", @"targetID=%u size=%ux%u fps=%u err=%d", targetID, w, h, fps, (int)stErr);
            if (stErr == kCGErrorSuccess) {
                self.cgDisplayStream = cgStreamObj;
                // If CGDisplayStream is stubbed/silent on macOS 15+ or static display, escalate to screenshot poll after 1.5s.
                __weak typeof(self) weakPoll = self;
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1500ULL * NSEC_PER_MSEC)),
                    self.lifecycleQueue,
                    ^{
                        @autoreleasepool {
                            IDCaptureController *strongPoll = weakPoll;
                            if (!strongPoll
                                || atomic_load_explicit(&strongPoll->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&strongPoll->_sleeping, memory_order_acquire)
                                || atomic_load_explicit(&strongPoll->_paused, memory_order_acquire)
                                || atomic_load_explicit(&strongPoll->_generation, memory_order_acquire) != startGen
                                || atomic_load_explicit(&strongPoll->_loggedFirstPb, memory_order_acquire)) {
                                return;
                            }
                            id_diag_log("cg_stream_silent", @"targetID=%u -> switching to screenshot poll fallback", targetID);
                            if (strongPoll.cgDisplayStream) {
                                id sObj = strongPoll.cgDisplayStream;
                                strongPoll.cgDisplayStream = nil;
                                IDCGDisplayStreamStopFn stopFn = (IDCGDisplayStreamStopFn)dlsym(RTLD_DEFAULT, "CGDisplayStreamStop");
                                if (stopFn) stopFn((__bridge CFTypeRef)sObj);
                            }
                            [strongPoll startFallbackPollLockedWithFilter:filter config:cfg width:w height:h fps:fps];
                        }
                    }
                );
                return YES;
            }
        } else {
            id_diag_log("cg_stream_null", @"targetID=%u size=%ux%u -> starting screenshot poll fallback", targetID, w, h);
        }
    }

    [self startFallbackPollLockedWithFilter:filter config:cfg width:w height:h fps:fps];
    return self.fallbackPollTimer != nil;
}

static inline BOOL id_sc_attempt_stale(IDCaptureController *ctrl, IDSCStartAttemptState *state, uint64_t startGen) {
    return atomic_load_explicit(&state->_timedOut, memory_order_acquire)
        || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)
        || atomic_load_explicit(&ctrl->_generation, memory_order_acquire) != startGen;
}

static inline void id_sc_sleep_retry_backoff(int attempt) {
    if (attempt <= 0) return;
    uint32_t delayUs = (uint32_t)(120000 + attempt * 50000);
    if (delayUs > 450000) delayUs = 450000;
    usleep((useconds_t)delayUs);
}

static inline void id_sc_log_content_err(int attempt, NSError *error) {
    id_diag_log("sc_content_err", @"attempt=%d code=%ld err=%@", attempt, error ? (long)error.code : 0L, error ? error.localizedDescription : @"nil");
}

static inline BOOL id_is_virtual_placeholder_frame(BOOL hasVirtual, BOOL isSingleWindow, CGRect scFrame) {
    return hasVirtual && !isSingleWindow && (scFrame.size.width < 320.0 || scFrame.size.height < 240.0);
}

static inline uint32_t id_default_logical_dim(uint32_t val, uint32_t minVal, uint32_t fallbackVal) {
    return val >= minVal ? val : fallbackVal;
}

static inline void id_log_vd_recreate(CGDirectDisplayID oldID, BOOL online, BOOL forceRecreate, uint32_t logW, uint32_t logH, uint32_t hiDPI) {
    id_diag_log("vd_recreate", @"oldID=%u online=%d force=%d req=%ux%u hiDPI=%u",
                oldID, online ? 1 : 0, forceRecreate ? 1 : 0, logW, logH, hiDPI);
}

static inline uint32_t id_effective_fps(uint32_t fps) {
    return fps > 0 ? fps : 30;
}

static inline uint32_t id_sc_max_watch_tier(BOOL isSingleWindow) {
    return isSingleWindow ? 1u : 2u;
}

static inline uint64_t id_sc_watch_delay_ms(uint32_t tier) {
    return (tier == 0) ? 1500ULL : 2000ULL;
}

- (SCContentFilter *)makeSCContentFilterForTarget:(id)targetObj
                                   isSingleWindow:(BOOL)isSingleWindow API_AVAILABLE(macos(12.3)) {
    if (isSingleWindow) {
        return [[SCContentFilter alloc] initWithDesktopIndependentWindow:(SCWindow *)targetObj];
    }
    return [[SCContentFilter alloc] initWithDisplay:(SCDisplay *)targetObj excludingWindows:@[]];
}

- (SCWindow *)findShareableWindowInContent:(SCShareableContent *)content
                               targetWinID:(uint32_t)targetWinID
                                   attempt:(int)attempt
                                     state:(IDSCStartAttemptState *)state
                                  outFrame:(CGRect *)outFrame
                                outFoundID:(uint32_t *)outFoundID API_AVAILABLE(macos(12.3)) {
    SCWindow *foundWin = nil;
    for (SCWindow *win in content.windows) {
        if (win.windowID == targetWinID) {
            foundWin = win;
            break;
        }
    }
    if (!foundWin || foundWin.frame.size.width < 64.0 || foundWin.frame.size.height < 64.0) {
        state.displayMissing = YES;
        id_diag_log("sc_window_missing", @"attempt=%d windowID=%u count=%lu", attempt, targetWinID, (unsigned long)content.windows.count);
        return nil;
    }
    CGRect scFrame = foundWin.frame;
    uint32_t lw = ((uint32_t)llround(scFrame.size.width)) & ~1u;
    uint32_t lh = ((uint32_t)llround(scFrame.size.height)) & ~1u;
    if (lw >= 64 && lh >= 64) {
        self.lastWindowLogW = lw;
        self.lastWindowLogH = lh;
        self.requestedLogicalW = lw;
        self.requestedLogicalH = lh;
    }
    if (outFrame) *outFrame = scFrame;
    if (outFoundID) *outFoundID = foundWin.windowID;
    return foundWin;
}

- (SCDisplay *)findShareableDisplayInContent:(SCShareableContent *)content
                                    targetID:(CGDirectDisplayID)targetID
                                  hasVirtual:(BOOL)hasVirtual
                                     attempt:(int)attempt
                                       state:(IDSCStartAttemptState *)state API_AVAILABLE(macos(12.3)) {
    SCDisplay *found = nil;
    for (SCDisplay *d in content.displays) {
        if (d.displayID == targetID) {
            found = d;
            break;
        }
    }
    if (!found) {
        if (hasVirtual || (targetID != kCGNullDirectDisplay && targetID != CGMainDisplayID())) {
            // NEVER fall back to content.displays.firstObject (Mac built-in screen)
            // when capturing a virtual display or explicit non-main displayID!
            state.displayMissing = YES;
            id_diag_log("sc_virtual_display_missing", @"attempt=%d targetID=%u count=%lu", attempt, targetID, (unsigned long)content.displays.count);
            return nil;
        }
        found = content.displays.firstObject;
    }
    return found;
}

- (id)resolveSCTargetFromContent:(SCShareableContent *)content
                  isSingleWindow:(BOOL)isSingleWindow
                     targetWinID:(uint32_t)targetWinID
                        targetID:(CGDirectDisplayID)targetID
                      hasVirtual:(BOOL)hasVirtual
                         attempt:(int)attempt
                           state:(IDSCStartAttemptState *)state
                        outFrame:(CGRect *)outFrame
                      outFoundID:(uint32_t *)outFoundID API_AVAILABLE(macos(12.3)) {
    if (isSingleWindow) {
        return [self findShareableWindowInContent:content
                                      targetWinID:targetWinID
                                          attempt:attempt
                                            state:state
                                         outFrame:outFrame
                                       outFoundID:outFoundID];
    }
    SCDisplay *found = [self findShareableDisplayInContent:content
                                                  targetID:targetID
                                                hasVirtual:hasVirtual
                                                   attempt:attempt
                                                     state:state];
    if (!found) return nil;
    if (outFrame) *outFrame = found.frame;
    if (outFoundID) *outFoundID = found.displayID;
    return found;
}

- (void)updateSCBoundsFrameIfValid:(CGRect)scFrame {
    if (scFrame.size.width > 0.0 && scFrame.size.height > 0.0) {
        os_unfair_lock_lock(&self->_boundsLock);
        self->_scDisplayFrame = scFrame;
        os_unfair_lock_unlock(&self->_boundsLock);
    }
}

- (void)resolveSCConfigWidth:(uint32_t *)outW
                      height:(uint32_t *)outH
                       baseW:(uint32_t)w
                       baseH:(uint32_t)h
                     scFrame:(CGRect)scFrame
              isSingleWindow:(BOOL)isSingleWindow {
    uint32_t cfgW = w;
    uint32_t cfgH = h;
    if (isSingleWindow) {
        double winScale = id_window_effective_scale(self.lastWindowScaleFactor, scFrame, self.hiDPI);
        uint32_t lw = scFrame.size.width >= 64.0 ? (((uint32_t)llround(scFrame.size.width)) & ~1u) : self.lastWindowLogW;
        uint32_t lh = scFrame.size.height >= 64.0 ? (((uint32_t)llround(scFrame.size.height)) & ~1u) : self.lastWindowLogH;
        id_compute_window_capture_pixels(&cfgW, &cfgH, lw, lh, winScale, self.maxPixelEdge);
    } else {
        fit_capture_to_sc_frame(&cfgW, &cfgH, scFrame, self.hiDPI, self.maxPixelEdge);
    }
    if (outW) *outW = cfgW;
    if (outH) *outH = cfgH;
}

- (void)launchSCStreamWithFilter:(SCContentFilter *)filter
                          config:(SCStreamConfiguration *)cfg
                            tier:(uint32_t)tier
                         attempt:(int)attempt
                        targetID:(CGDirectDisplayID)targetID
                         foundID:(uint32_t)foundID
                         scFrame:(CGRect)scFrame
                            cfgW:(uint32_t)cfgW
                            cfgH:(uint32_t)cfgH
                             fps:(uint32_t)fps
                  isSingleWindow:(BOOL)isSingleWindow
                        startGen:(uint64_t)startGen
                           state:(IDSCStartAttemptState *)state API_AVAILABLE(macos(12.3)) {
    BOOL wantCursor = cfg.showsCursor;
    atomic_store_explicit(&self->_scConfiguredFps, id_effective_fps(fps), memory_order_release);

    if (tier >= 2 && !isSingleWindow) {
        state.wantCgFallback = YES;
        state.fallbackFilter = filter;
        state.fallbackCfg = cfg;
        state.fallbackW = cfgW;
        state.fallbackH = cfgH;
        state.fallbackCursor = wantCursor;
        dispatch_semaphore_signal(state.sem);
        return;
    }

    SCStream *stream = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:self];
    NSError *addErr = nil;
    if (![stream addStreamOutput:self type:SCStreamOutputTypeScreen sampleHandlerQueue:self.queue error:&addErr]) {
        id_diag_log("sc_add_output_err", @"tier=%u err=%@", tier, addErr ? addErr.localizedDescription : @"nil");
        dispatch_semaphore_signal(state.sem);
        return;
    }
    // Reset first-frame tracking BEFORE startCaptureWithCompletionHandler: so a fast
    // initial frame arriving before the completion handler is NEVER wiped out (which
    // otherwise caused sc_first_frame_watchdog to falsely kill static cross-Space streams).
    atomic_store_explicit(&self->_loggedFirstPb, NO, memory_order_release);
    atomic_store_explicit(&self->_nullPbLogCount, 0, memory_order_release);
    atomic_store_explicit(&self->_windowResizePending, NO, memory_order_release);
    atomic_store_explicit(&self->_windowFallbackActive, NO, memory_order_release);
    if (isSingleWindow) {
        self.fallbackScFilter = filter;
        self.fallbackScConfig = cfg;
        self.fallbackWidth = cfgW;
        self.fallbackHeight = cfgH;
    }
    [stream startCaptureWithCompletionHandler:^(NSError *startErr) {
        @autoreleasepool {
            BOOL stale = id_sc_attempt_stale(self, state, startGen);
            if (!startErr && !stale) {
                self.scStream = stream;
                self.windowScaleRebuildPending = NO;
                state.ok = YES;
            } else if (!startErr) {
                // Controller stopped, timed out, or superseded mid-start: tear down orphan immediately.
                [stream stopCaptureWithCompletionHandler:^(NSError *e) { (void)e; }];
            }
            id_diag_log(
                "sc_start",
                @"attempt=%d tier=%u fmt=%s targetID=%u foundID=%u scFrame=(%.0f,%.0f %.0fx%.0f) cfg=%ux%u fps=%u showsCursor=%d ok=%d err=%@",
                attempt,
                tier,
                tier == 0 ? "420v" : "BGRA",
                targetID,
                foundID,
                scFrame.origin.x,
                scFrame.origin.y,
                scFrame.size.width,
                scFrame.size.height,
                cfgW,
                cfgH,
                fps,
                wantCursor ? 1 : 0,
                state.ok ? 1 : 0,
                startErr ? startErr.localizedDescription : @"none"
            );
            dispatch_semaphore_signal(state.sem);
        }
    }];
}

- (void)armSingleWindowFallbackIfNeeded:(BOOL)isSingleWindow startGen:(uint64_t)startGen {
    if (!isSingleWindow) return;
    // If a single window lives on another macOS Space and SCStream has not yet
    // delivered a live CVPixelBuffer after 450ms (e.g. SCFrameStatusSuspended),
    // start a 2fps SCScreenshotManager/CGWindowListCreateImage fallback alongside
    // SCStream so PiP opens immediately without switching Spaces.
    __weak typeof(self) weakWinFb = self;
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(450ULL * NSEC_PER_MSEC)),
        self.lifecycleQueue,
        ^{
            @autoreleasepool {
                IDCaptureController *strongWin = weakWinFb;
                if (id_ctrl_is_inactive_or_stale(strongWin, startGen)
                    || atomic_load_explicit(&strongWin->_loggedFirstPb, memory_order_acquire)
                    || strongWin.fallbackPollTimer != nil) {
                    return;
                }
                if (strongWin.fallbackScFilter && strongWin.fallbackScConfig
                    && strongWin.fallbackWidth >= 128 && strongWin.fallbackHeight >= 96) {
                    [strongWin startFallbackPollLockedWithFilter:strongWin.fallbackScFilter
                                                          config:strongWin.fallbackScConfig
                                                           width:strongWin.fallbackWidth
                                                          height:strongWin.fallbackHeight
                                                             fps:2];
                }
            }
        }
    );
}

- (BOOL)shouldStopSCRetriesForState:(IDSCStartAttemptState *)state hasVirtual:(BOOL)hasVirtual attempt:(int)attempt {
    if (state.displayMissing && hasVirtual && self.virtualDisplay && attempt == 1 && !self.virtualDisplay.lastModeMatchedExact) {
        [self.virtualDisplay selectMatchingCGDisplayModeLogicalW:self.requestedLogicalW
                                                        logicalH:self.requestedLogicalH];
    }
    int nonMissingLimit = hasVirtual ? 3 : 1;
    return !state.displayMissing && attempt >= nonMissingLimit;
}

- (BOOL)isVirtualDisplayCurrentlyOnline {
    return self.virtualDisplay != nil
        && self.displayID != kCGNullDirectDisplay
        && CGDisplayIsOnline(self.displayID);
}

- (BOOL)isOnlineVirtualDisplayMatchingLogicalW:(uint32_t)logW logicalH:(uint32_t)logH {
    CGRect curBounds = CGDisplayBounds(self.displayID);
    if (curBounds.size.width < 320.0 || curBounds.size.height < 240.0) {
        os_unfair_lock_lock(&self->_boundsLock);
        curBounds = self->_scDisplayFrame;
        os_unfair_lock_unlock(&self->_boundsLock);
    }
    uint32_t curW = (uint32_t)llround(curBounds.size.width);
    uint32_t curH = (uint32_t)llround(curBounds.size.height);
    return curW >= 320 && curH >= 240
        && abs((int)curW - (int)logW) <= 2
        && abs((int)curH - (int)logH) <= 2;
}

- (BOOL)prepareRestartOnQueueWithTargetW:(uint32_t *)ioW
                                 targetH:(uint32_t *)ioH
                           forceRecreate:(BOOL)forceRecreate
                                 outVdOk:(BOOL *)outVdOk {
    __block uint32_t w = *ioW;
    __block uint32_t h = *ioH;
    __block BOOL vdOk = YES;
    __block BOOL encOk = NO;
    dispatch_sync(self.queue, ^{
        if (id_ctrl_stopped_or_sleeping(self)) {
            return;
        }
        if (self.useVirtualDisplay) {
            vdOk = [self ensureVirtualDisplayOnlineForceRecreate:forceRecreate];
            if (!vdOk) return;
        }
        uint32_t minW = self.windowID != 0 ? 128u : 320u;
        uint32_t minH = self.windowID != 0 ? 96u : 240u;
        if (w < minW || h < minH) {
            uint32_t logW = id_default_logical_dim(self.requestedLogicalW, minW, self.windowID != 0 ? 640u : 1024u);
            uint32_t logH = id_default_logical_dim(self.requestedLogicalH, minH, self.windowID != 0 ? 480u : 768u);
            [self computeCapturePixelWidth:&w height:&h logicalWidth:logW logicalHeight:logH];
        }
        encOk = [self createEncoderWidth:w height:h];
    });
    *ioW = w;
    *ioH = h;
    if (outVdOk) *outVdOk = vdOk;
    return encOk;
}

- (void)handleRestartGaveUpForAttempt:(int)attempt vdOk:(BOOL)vdOk encOk:(BOOL)encOk winGone:(BOOL)winGone {
    id_diag_log(
        "sc_restart_stopped",
        @"attempt=%d denied=%d vdOk=%d encOk=%d winGone=%d",
        attempt,
        atomic_load_explicit(&gLastScreenCaptureDenied, memory_order_acquire) ? 1 : 0,
        vdOk ? 1 : 0,
        encOk ? 1 : 0,
        winGone ? 1 : 0
    );
    if (self.windowID != 0 && self.queue) {
        dispatch_async(self.queue, ^{
            [self notifyCaptureEndedLocked];
        });
    }
}

// Must only be called on `self.lifecycleQueue`.
- (BOOL)startScreenCaptureKitLockedWithWidth:(uint32_t)w height:(uint32_t)h {
    if (@available(macOS 12.3, *)) {
        CGDirectDisplayID targetID = self.displayID;
        uint32_t fps = id_effective_fps(self.fps);
        BOOL hasVirtual = (self.virtualDisplay != nil);
        // Cold-start CGVirtualDisplay registration in ScreenCaptureKit can take ~3-4s on macOS 15+.
        // Do NOT pre-block on `CGPreflightScreenCaptureAccess()`, which frequently false-negatives
        // for CLI binaries launched under an authorized terminal on macOS 14/15; instead let
        // `SCShareableContent` report real `-3801` (SCStreamErrorUserDeclined) if actually denied.
        int maxAttempts = hasVirtual ? 15 : 2;
        uint32_t tier = atomic_load_explicit(&_captureTier, memory_order_acquire);

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            if (id_ctrl_is_inactive(self)) {
                return NO;
            }
            id_sc_sleep_retry_backoff(attempt);

            uint64_t startGen = atomic_load_explicit(&_generation, memory_order_acquire);
            IDSCStartAttemptState *state = [IDSCStartAttemptState new];
            state.sem = dispatch_semaphore_create(0);
            state.fallbackW = w;
            state.fallbackH = h;
            state.fallbackCursor = atomic_load_explicit(&_atomicShowCursor, memory_order_acquire);
            atomic_store_explicit(&state->_timedOut, NO, memory_order_release);

            BOOL isSingleWindow = (self.windowID != 0);
            uint32_t targetWinID = self.windowID;
            [SCShareableContent getShareableContentExcludingDesktopWindows:isSingleWindow
                                                       onScreenWindowsOnly:!isSingleWindow
                                                         completionHandler:^(SCShareableContent *content, NSError *error) {
                @autoreleasepool {
                    if (id_sc_attempt_stale(self, state, startGen)) {
                        dispatch_semaphore_signal(state.sem);
                        return;
                    }
                    if (error || !content) {
                        if (error && error.code == -3801) {
                            state.permissionDenied = YES;
                            atomic_store_explicit(&gLastScreenCaptureDenied, YES, memory_order_release);
                            id_diag_log("sc_permission_denied", @"attempt=%d targetID=%u code=%ld err=%@", attempt, targetID, (long)error.code, error.localizedDescription);
                        } else {
                            id_sc_log_content_err(attempt, error);
                        }
                        dispatch_semaphore_signal(state.sem);
                        return;
                    }
                    atomic_store_explicit(&gLastScreenCaptureDenied, NO, memory_order_release);
                    CGRect scFrame = CGRectZero;
                    uint32_t foundID = 0;
                    id targetObj = [self resolveSCTargetFromContent:content
                                                     isSingleWindow:isSingleWindow
                                                        targetWinID:targetWinID
                                                           targetID:targetID
                                                         hasVirtual:hasVirtual
                                                            attempt:attempt
                                                              state:state
                                                           outFrame:&scFrame
                                                         outFoundID:&foundID];
                    if (!targetObj) {
                        dispatch_semaphore_signal(state.sem);
                        return;
                    }
                    if (id_is_virtual_placeholder_frame(hasVirtual, isSingleWindow, scFrame)) {
                        // Intel macOS (x86_64) briefly exposes newly created CGVirtualDisplays in
                        // SCShareableContent with a 1x1 placeholder frame before WindowServer commits
                        // the real mode; starting SCStream against a 1x1 SCDisplay yields 0 frames
                        // forever. Treat <320x240 as not-yet-ready and retry until the real mode lands.
                        state.displayMissing = YES;
                        id_diag_log(
                            "sc_virtual_display_placeholder",
                            @"attempt=%d targetID=%u scFrame=(%.0f,%.0f %.0fx%.0f)",
                            attempt,
                            targetID,
                            scFrame.origin.x,
                            scFrame.origin.y,
                            scFrame.size.width,
                            scFrame.size.height
                        );
                        dispatch_semaphore_signal(state.sem);
                        return;
                    }
                    SCContentFilter *filter = [self makeSCContentFilterForTarget:targetObj isSingleWindow:isSingleWindow];
                    [self updateSCBoundsFrameIfValid:scFrame];

                    uint32_t cfgW = w;
                    uint32_t cfgH = h;
                    [self resolveSCConfigWidth:&cfgW height:&cfgH baseW:w baseH:h scFrame:scFrame isSingleWindow:isSingleWindow];

                    SCStreamConfiguration *cfg = [self buildSCStreamConfigWithWidth:cfgW
                                                                             height:cfgH
                                                                                fps:fps
                                                                            scFrame:scFrame
                                                                               tier:tier];
                    [self launchSCStreamWithFilter:filter
                                            config:cfg
                                              tier:tier
                                           attempt:attempt
                                          targetID:targetID
                                           foundID:foundID
                                           scFrame:scFrame
                                              cfgW:cfgW
                                              cfgH:cfgH
                                               fps:fps
                                    isSingleWindow:isSingleWindow
                                          startGen:startGen
                                             state:state];
                }
            }];

            long waitRes = dispatch_semaphore_wait(state.sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
            if (waitRes != 0) {
                atomic_store_explicit(&state->_timedOut, YES, memory_order_release);
                id_diag_log("sc_start_timeout", @"attempt=%d tier=%u targetID=%u", attempt, tier, targetID);
            }
            if (state.wantCgFallback && !state.permissionDenied) {
                state.ok = [self startCoreGraphicsFallbackLockedWithFilter:state.fallbackFilter
                                                                    config:state.fallbackCfg
                                                                     width:state.fallbackW
                                                                    height:state.fallbackH
                                                                       fps:fps
                                                                showCursor:state.fallbackCursor];
            }
            if (state.ok) {
                [self armSingleWindowFallbackIfNeeded:isSingleWindow startGen:startGen];
                if (tier < id_sc_max_watch_tier(isSingleWindow)) {
                    // First-frame watchdog with automatic escalation for Intel/AMD Macs where
                    // SCStream starts cleanly yet emits 0 frames:
                    //   Tier 0 (NV12) --1.5s--> Tier 1 (minimal 32BGRA) --2.0s--> Tier 2 (CGDisplayStream / Screenshot fallback)
                    // Pass attempt:0 so escalation reuses the existing online CGVirtualDisplay
                    // WITHOUT re-applying display modes or flickering the Mac's main screen.
                    uint64_t watchDelayMs = id_sc_watch_delay_ms(tier);
                    __weak typeof(self) weakWatch = self;
                    dispatch_after(
                        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(watchDelayMs * NSEC_PER_MSEC)),
                        self.lifecycleQueue,
                        ^{
                            @autoreleasepool {
                                IDCaptureController *strongWatch = weakWatch;
                                if (id_ctrl_is_inactive_or_stale(strongWatch, startGen)
                                    || atomic_load_explicit(&strongWatch->_windowResizePending, memory_order_acquire)
                                    || atomic_load_explicit(&strongWatch->_loggedFirstPb, memory_order_acquire)) {
                                    return;
                                }
                                uint32_t nextTier = tier + 1;
                                atomic_store_explicit(&strongWatch->_captureTier, nextTier, memory_order_release);
                                id_diag_log(
                                    "sc_first_frame_watchdog",
                                    @"targetID=%u silent after %llums -> escalating tier %u->%u",
                                    targetID,
                                    (unsigned long long)watchDelayMs,
                                    tier,
                                    nextTier
                                );
                                [strongWatch scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0];
                            }
                        }
                    );
                }
                return YES;
            }
            if (state.permissionDenied) {
                return NO;
            }
            if ([self shouldStopSCRetriesForState:state hasVirtual:hasVirtual attempt:attempt]) break;
        }
        return NO;
    }
    return NO;
}

- (BOOL)ensureVirtualDisplayOnlineForceRecreate:(BOOL)forceRecreate {
    if (!self.useVirtualDisplay) return YES;
    uint32_t logW = id_default_logical_dim(self.requestedLogicalW, 320, 1024);
    uint32_t logH = id_default_logical_dim(self.requestedLogicalH, 240, 768);

    BOOL online = [self isVirtualDisplayCurrentlyOnline];
    if (online && !forceRecreate) {
        // Avoid calling `applySettings:` / `CGDisplaySetDisplayMode` when the virtual display is
        // already online at the requested geometry & HiDPI scale — redundant mode-set calls force
        // WindowServer to flash the Mac's primary display on Intel hardware!
        BOOL sameDims = [self isOnlineVirtualDisplayMatchingLogicalW:logW logicalH:logH];
        if (sameDims && self.virtualDisplay.hiDPI == self.hiDPI) {
            return YES;
        }
        self.virtualDisplay.hiDPI = self.hiDPI;
        [self.virtualDisplay applyWidth:logW height:logH];
        return YES;
    }

    id_log_vd_recreate(self.displayID, online, forceRecreate, logW, logH, self.hiDPI);
    os_unfair_lock_lock(&self->_boundsLock);
    self->_scDisplayFrame = CGRectZero;
    os_unfair_lock_unlock(&self->_boundsLock);
    @autoreleasepool {
        self.virtualDisplay = nil;
    }
    if (online) {
        // Give WindowServer a brief settle window to finalize old CGVirtualDisplay teardown
        // before creating the replacement with the same serialNum (avoids displayID churn).
        usleep(100000);
    }
    __weak typeof(self) weakSelf = self;
    IDVirtualDisplayWrapper *vd = [[IDVirtualDisplayWrapper alloc]
        initWithWidth:logW
               height:logH
                hiDPI:self.hiDPI
            productID:0x5B11u
            serialNum:self.displaySerial
                 name:(self.displayName ?: @"idis")
   terminationHandler:^(id display, NSError * _Nullable error) {
        id_diag_log("vd_terminated", @"err=%@", error ? error.localizedDescription : @"none");
        IDCaptureController *strongSelf = weakSelf;
        if (!strongSelf
            || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
            || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
            || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
            return;
        }
        dispatch_async(strongSelf.queue, ^{
            if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
                return;
            }
            if (!strongSelf.virtualDisplay || (display && strongSelf.virtualDisplay.displayObj != display)) {
                return;
            }
            [strongSelf scheduleCaptureRestartAfterMs:600 targetW:0 targetH:0 attempt:2];
        });
    }];
    if (!vd || vd.displayID == kCGNullDirectDisplay) {
        return NO;
    }
    self.virtualDisplay = vd;
    self.displayID = vd.displayID;
    atomic_store_explicit(&_atomicDisplayID, (uint32_t)vd.displayID, memory_order_release);
    int waitSt = id_ctrl_wait_vd_mode(self, vd, logW, logH, 12, (1u << 0) | (1u << 2) | (1u << 5), 0, YES);
    return waitSt >= 0;
}

- (void)scheduleCaptureRestartAfterMs:(int64_t)delayMs targetW:(uint32_t)targetW targetH:(uint32_t)targetH attempt:(int)attempt {
    uint64_t myGen = atomic_fetch_add_explicit(&_generation, 1, memory_order_acq_rel) + 1;
    __weak typeof(self) weakSelf = self;
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC),
        self.lifecycleQueue,
        ^{
            @autoreleasepool {
                IDCaptureController *strongSelf = weakSelf;
                if (id_ctrl_is_inactive_or_stale(strongSelf, myGen)) return;
                if (id_is_screen_locked()) {
                    // Screen is locked: avoid thrashing SCShareableContent; unlock observer will trigger immediately on unlock.
                    id_diag_log("sc_restart_deferred_locked", @"attempt=%d", attempt);
                    [strongSelf scheduleCaptureRestartAfterMs:2500 targetW:targetW targetH:targetH attempt:attempt];
                    return;
                }
                [strongSelf stopScreenCaptureKitLocked];

                uint32_t w = targetW;
                uint32_t h = targetH;
                BOOL vdOk = YES;
                BOOL encOk = [strongSelf prepareRestartOnQueueWithTargetW:&w
                                                                  targetH:&h
                                                            forceRecreate:(attempt >= 2)
                                                                  outVdOk:&vdOk];

                BOOL ok = NO;
                if (vdOk && encOk && id_ctrl_can_continue_restart(strongSelf, myGen)) {
                    ok = [strongSelf startScreenCaptureKitLockedWithWidth:w height:h];
                }
                if (!ok && id_ctrl_can_continue_restart(strongSelf, myGen)) {
                    CGRect winCheckRect = CGRectZero;
                    BOOL winGone = (strongSelf.windowID != 0 && attempt >= 2 && !id_query_window_bounds(strongSelf.windowID, &winCheckRect));
                    if (atomic_load_explicit(&gLastScreenCaptureDenied, memory_order_acquire) || attempt >= 6 || winGone) {
                        [strongSelf handleRestartGaveUpForAttempt:attempt vdOk:vdOk encOk:encOk winGone:winGone];
                        return;
                    }
                    // Capped exponential backoff (0.5s -> 1s -> 2s -> 4s -> 5s), bounded to avoid infinite flicker loops.
                    int nextAttempt = attempt + 1;
                    int64_t nextDelay = (int64_t)MIN(5000, 500 * (1 << MIN(attempt, 3)));
                    id_diag_log("sc_restart_retry", @"attempt=%d nextDelayMs=%lld vdOk=%d encOk=%d", attempt, (long long)nextDelay, vdOk ? 1 : 0, encOk ? 1 : 0);
                    [strongSelf scheduleCaptureRestartAfterMs:nextDelay targetW:targetW targetH:targetH attempt:nextAttempt];
                }
            }
        }
    );
}

- (void)notifyCaptureEndedLocked {
    if (atomic_load_explicit(&_stopped, memory_order_acquire)) return;
    IDFrameCallback cb = self.callback;
    void *cbCtx = self.callbackCtx;
    if (cb && cbCtx) {
        cb(cbCtx, 0, 0, 0, -1, NULL, 0);
    }
}

- (void)applyWindowResizeWidth:(uint32_t)nextW
                        height:(uint32_t)nextH
                  forceRebuild:(BOOL)forceRebuild
                           seq:(uint64_t)seq {
    if (nextW < 128 || nextH < 96) return;
    __weak IDCaptureController *weakSelf = self;
    dispatch_async(self.lifecycleQueue, ^{
        @autoreleasepool {
            IDCaptureController *strongSelf = weakSelf;
            if (!strongSelf
                || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
                return;
            }
            BOOL updatedInPlace = NO;
            // When the window's backing scale changed (e.g. moved between 2x Retina and 1x external
            // display), always rebuild SCContentFilter + SCStream instead of calling in-place
            // `updateConfiguration:`: macOS SCK otherwise clips/pads content into the top-left 1/4
            // quadrant and can corrupt Metal-backed windows (such as iTerm2).
            if (!forceRebuild) {
                if (@available(macOS 12.3, *)) {
                    uint32_t curTier = atomic_load_explicit(&strongSelf->_captureTier, memory_order_acquire);
                    if (strongSelf.scStream && curTier < 2) {
                        os_unfair_lock_lock(&strongSelf->_boundsLock);
                        CGRect cachedScFrame = strongSelf->_scDisplayFrame;
                        os_unfair_lock_unlock(&strongSelf->_boundsLock);
                        if (cachedScFrame.size.width < 64.0 || cachedScFrame.size.height < 64.0) {
                            cachedScFrame = CGRectMake(0, 0, strongSelf.lastWindowLogW, strongSelf.lastWindowLogH);
                        }
                        uint32_t effFps = strongSelf.fps > 0 ? strongSelf.fps : 30;
                        SCStreamConfiguration *cfg = [strongSelf buildSCStreamConfigWithWidth:nextW
                                                                                       height:nextH
                                                                                          fps:effFps
                                                                                      scFrame:cachedScFrame
                                                                                         tier:curTier];

                        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                        __block NSError *updErr = nil;
                        [strongSelf.scStream updateConfiguration:cfg completionHandler:^(NSError * _Nullable error) {
                            updErr = error;
                            dispatch_semaphore_signal(sem);
                        }];
                        long waitRes = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
                        if (waitRes == 0 && !updErr
                            && !atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)) {
                            __block BOOL encOk = NO;
                            dispatch_sync(strongSelf.queue, ^{
                                if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)) return;
                                encOk = [strongSelf createEncoderWidth:nextW height:nextH];
                                strongSelf.lastWindowReconfigNs = id_monotonic_ns();
                                // Never clobber a newer concurrent resize/scale-change pending on `self.queue`.
                                if (strongSelf.windowResizeSeq == seq) {
                                    strongSelf.windowFreezeStartNs = 0;
                                    strongSelf.windowScaleRebuildPending = NO;
                                    atomic_store_explicit(&strongSelf->_windowResizePending, NO, memory_order_release);
                                }
                                atomic_store_explicit(&strongSelf->_forceNextKeyframe, YES, memory_order_release);
                            });
                            if (encOk) {
                                updatedInPlace = YES;
                                id_diag_log("sc_window_resize_applied", @"mode=updateConfiguration windowID=%u pix=%ux%u", strongSelf.windowID, nextW, nextH);
                            }
                        } else {
                            id_diag_log("sc_window_resize_upd_err", @"windowID=%u waitRes=%ld err=%@", strongSelf.windowID, waitRes, updErr ? updErr.localizedDescription : @"<nil>");
                        }
                    }
                }
            }
            if (!updatedInPlace) {
                id_diag_log("sc_window_resize_rebuild", @"windowID=%u forceRebuild=%d pix=%ux%u", strongSelf.windowID, forceRebuild ? 1 : 0, nextW, nextH);
                atomic_store_explicit(&strongSelf->_captureTier, 0, memory_order_release);
                [strongSelf scheduleCaptureRestartAfterMs:0 targetW:nextW targetH:nextH attempt:0];
            }
        }
    });
}

- (void)scheduleCaptureRestartAfterMs:(int64_t)delayMs targetW:(uint32_t)targetW targetH:(uint32_t)targetH {
    [self scheduleCaptureRestartAfterMs:delayMs targetW:targetW targetH:targetH attempt:0];
}

static void capture_screen_unlocked_cb(
    CFNotificationCenterRef center,
    void *observer,
    CFNotificationName name,
    const void *object,
    CFDictionaryRef userInfo
) {
    (void)center; (void)name; (void)object; (void)userInfo;
    IDCaptureController *ctrl = (__bridge IDCaptureController *)observer;
    if (!ctrl || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
    id_diag_log("screen_unlocked", @"displayID=%u", atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire));
    atomic_store_explicit(&ctrl->_sleeping, NO, memory_order_release);
    if (!atomic_load_explicit(&ctrl->_paused, memory_order_acquire)) {
        [ctrl scheduleCaptureRestartAfterMs:350 targetW:0 targetH:0 attempt:0];
    }
}

static void id_unlock_keepalive_timer_cb(CFRunLoopTimerRef timer, void *info) {
    (void)timer;
    (void)info;
}

- (void)unlockObserverMain {
    @autoreleasepool {
        CFRunLoopRef rl = CFRunLoopGetCurrent();
        if (rl) {
            CFRetain(rl);
            @synchronized(self) {
                self.unlockRunLoop = rl;
            }
        }
        // Attach a lightweight keepalive timer to this thread's CFRunLoop so CFRunLoopRunInMode
        // genuinely blocks in mach_msg instead of returning kCFRunLoopRunFinished immediately
        // and spinning 100% of one CPU core!
        CFRunLoopTimerRef keepAlive = CFRunLoopTimerCreate(
            kCFAllocatorDefault,
            CFAbsoluteTimeGetCurrent() + 60.0,
            60.0,
            0,
            0,
            id_unlock_keepalive_timer_cb,
            NULL
        );
        if (rl && keepAlive) {
            CFRunLoopAddTimer(rl, keepAlive, kCFRunLoopDefaultMode);
        }
        CFNotificationCenterRef dist = CFNotificationCenterGetDistributedCenter();
        if (dist) {
            CFNotificationCenterAddObserver(
                dist,
                (__bridge const void *)self,
                capture_screen_unlocked_cb,
                CFSTR("com.apple.screenIsUnlocked"),
                NULL,
                CFNotificationSuspensionBehaviorDeliverImmediately
            );
        }
        while (!atomic_load_explicit(&_stopped, memory_order_acquire)) {
            CFRunLoopRunResult res = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, true);
            if (res == kCFRunLoopRunFinished && !atomic_load_explicit(&_stopped, memory_order_acquire)) {
                usleep(250000);
            }
        }
        if (dist) {
            CFNotificationCenterRemoveObserver(
                dist,
                (__bridge const void *)self,
                CFSTR("com.apple.screenIsUnlocked"),
                NULL
            );
        }
        if (keepAlive) {
            CFRunLoopTimerInvalidate(keepAlive);
            CFRelease(keepAlive);
        }
        @synchronized(self) {
            if (self.unlockRunLoop == rl) {
                self.unlockRunLoop = NULL;
            }
        }
        if (rl) {
            CFRelease(rl);
        }
    }
}

- (void)installLifecycleObservers {
    __weak typeof(self) weakSelf = self;

    // Register IOKit power notifications on lifecycleQueue (works in headless CLI without NSApplication RunLoop!).
    _powerPort = IORegisterForSystemPower((__bridge void *)self, &_powerNotifyPort, capture_power_callback, &_powerNotifier);
    if (_powerPort && _powerNotifyPort) {
        IONotificationPortSetDispatchQueue(_powerNotifyPort, self.lifecycleQueue);
    }

    // Run a lightweight CFRunLoop thread for `com.apple.screenIsUnlocked` distributed notifications
    // so headless CLI sessions immediately recover SCStream/VT after Lock Screen or Dark Wake!
    self.unlockObserverThread = [[NSThread alloc] initWithTarget:self selector:@selector(unlockObserverMain) object:nil];
    self.unlockObserverThread.name = @"idis-mac-unlock";
    [self.unlockObserverThread start];

    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.queue);
    if (timer) {
        dispatch_source_set_event_handler(timer, ^{
            @autoreleasepool {
                IDCaptureController *strongSelf = weakSelf;
                if (!strongSelf
                    || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                    || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                    || !strongSelf.vtSession) return;
                if (atomic_exchange_explicit(&strongSelf->_hasPendingEncode, NO, memory_order_acq_rel)) {
                    OSStatus compSt = VTCompressionSessionCompleteFrames(strongSelf.vtSession, kCMTimeInvalid);
                    if (compSt != noErr) {
                        [strongSelf handleVTEncodeFailure:compSt isRefine:NO];
                    }
                }
            }
        });
        dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
        dispatch_resume(timer);
        self.flushTimer = timer;
    }

    dispatch_source_t refine = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.queue);
    if (refine) {
        dispatch_source_set_event_handler(refine, ^{
            @autoreleasepool {
                IDCaptureController *strongSelf = weakSelf;
                if (!strongSelf
                    || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                    || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                    || !strongSelf.refineVtSession) return;
                if (!strongSelf.needsRefine || !strongSelf.lastPixelBuffer) return;

                // Keep `lastPixelBuffer` retained on the controller (released on pause/stop/replacement)
                // so static-screen screenshots (`id_macos_capture_screenshot_png`) and on-demand IDR
                // requests stay instant in-memory instead of falling back to external `screencapture`.
                __attribute__((objc_precise_lifetime)) id retainedPb = strongSelf.lastPixelBuffer;
                CVPixelBufferRef pb = (__bridge CVPixelBufferRef)retainedPb;
                strongSelf.needsRefine = NO;

                static NSDictionary *kRefineKeyProps = nil;
                static dispatch_once_t refineOnce;
                dispatch_once(&refineOnce, ^{
                    kRefineKeyProps = @{
                        (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES,
                    };
                });
                int32_t effFps = (int32_t)(strongSelf.fps > 0 ? strongSelf.fps : 30);
                int64_t step90k = 90000 / effFps;
                if (step90k < 1) step90k = 1;
                strongSelf.frameIndex++;
                strongSelf.lastPts90k += step90k;
                CMTime pts = CMTimeMake(strongSelf.lastPts90k, 90000);
                CMTime dur = CMTimeMake(step90k, 90000);
                OSStatus encSt = VTCompressionSessionEncodeFrame(
                    strongSelf.refineVtSession,
                    pb,
                    pts,
                    dur,
                    (__bridge CFDictionaryRef)kRefineKeyProps,
                    (void *)(uintptr_t)1,
                    NULL
                );
                OSStatus compSt = VTCompressionSessionCompleteFrames(strongSelf.refineVtSession, kCMTimeInvalid);
                id_diag_log(
                    "vt_refine_trigger",
                    @"pb=%zux%zu encSt=%d compSt=%d",
                    CVPixelBufferGetWidth(pb),
                    CVPixelBufferGetHeight(pb),
                    (int)encSt,
                    (int)compSt
                );
                if (encSt != noErr) {
                    [strongSelf handleVTEncodeFailure:encSt isRefine:YES];
                } else if (compSt != noErr) {
                    [strongSelf handleVTEncodeFailure:compSt isRefine:YES];
                }
            }
        });
        dispatch_source_set_timer(refine, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
        dispatch_resume(refine);
        self.refineTimer = refine;
    }
}

- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error API_AVAILABLE(macos(12.3)) {
    id_diag_log("sc_error", @"didStopWithError=%@", error ? error.localizedDescription : @"<nil>");
    if (atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)
        || atomic_load_explicit(&_paused, memory_order_acquire)) return;
    // Dispatch onto lifecycleQueue so self.scStream comparison is strictly synchronized with start/stop.
    __weak IDCaptureController *weakSelf = self;
    dispatch_async(self.lifecycleQueue, ^{
        IDCaptureController *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
            || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
            || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) return;
        if (stream != strongSelf.scStream) return;
        if (strongSelf.windowID != 0) {
            CGRect winCheckRect = CGRectZero;
            if (!id_query_window_bounds(strongSelf.windowID, &winCheckRect)) {
                id_diag_log("sc_window_closed_on_stop", @"windowID=%u", strongSelf.windowID);
                if (strongSelf.queue) {
                    dispatch_async(strongSelf.queue, ^{
                        [strongSelf notifyCaptureEndedLocked];
                    });
                }
                return;
            }
        }
        [strongSelf scheduleCaptureRestartAfterMs:500 targetW:0 targetH:0];
    });
}

static inline double id_clamp_window_scale(double s) {
    if (s > 2.0) return 2.0;
    if (s < 1.0) return 1.0;
    return s;
}

- (void)extractSCFrameAttachments:(CMSampleBufferRef)sampleBuffer
                      scaleFactor:(double *)outScaleFactor
                     contentScale:(double *)outContentScale
                      contentRect:(CGRect *)outContentRect API_AVAILABLE(macos(12.3)) {
    CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
    if (!attachments || CFArrayGetCount(attachments) == 0) return;
    NSDictionary *att = (__bridge NSDictionary *)CFArrayGetValueAtIndex(attachments, 0);
    NSNumber *sf = att[SCStreamFrameInfoScaleFactor];
    if (sf && outScaleFactor) *outScaleFactor = sf.doubleValue;
    NSNumber *cs = att[SCStreamFrameInfoContentScale];
    if (cs && outContentScale) *outContentScale = cs.doubleValue;
    CFDictionaryRef crDict = (__bridge CFDictionaryRef)att[SCStreamFrameInfoContentRect];
    if (crDict && outContentRect) {
        CGRectMakeWithDictionaryRepresentation(crDict, outContentRect);
    }
}

static BOOL id_vd_mode_drifted(
    uint32_t wantLogW,
    uint32_t wantLogH,
    uint32_t wantPixW,
    uint32_t wantPixH,
    uint32_t modeLogW,
    uint32_t modeLogH,
    uint32_t modeW,
    uint32_t modeH
) {
    if (wantLogW < 320 || wantLogH < 240) return NO;
    return modeLogW != wantLogW || modeLogH != wantLogH || modeW != wantPixW || modeH != wantPixH;
}

static BOOL id_needs_padding_heal(
    BOOL isSingleWindow,
    uint32_t pbW,
    uint32_t pbH,
    uint32_t realPixW,
    uint32_t realPixH,
    uint32_t healW,
    uint32_t healH,
    uint32_t minHealPixW,
    uint32_t minHealPixH
) {
    if (realPixW < minHealPixW || realPixH < minHealPixH) return NO;
    if (healW == pbW && healH == pbH) return NO;
    if (isSingleWindow) {
        return pbW > healW + 8 || pbH > healH + 8 || pbW + 8 < healW || pbH + 8 < healH;
    }
    return pbW > realPixW + 8 || pbH > realPixH + 8;
}

- (void)kickWindowFallbackPollForGen:(uint64_t)curGen {
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.lifecycleQueue, ^{
        @autoreleasepool {
            IDCaptureController *strongSelf = weakSelf;
            if (id_ctrl_is_inactive_or_stale(strongSelf, curGen)) {
                return;
            }
            if (!strongSelf.fallbackPollTimer
                && strongSelf.fallbackScFilter
                && strongSelf.fallbackScConfig
                && strongSelf.fallbackWidth >= 128
                && strongSelf.fallbackHeight >= 96) {
                [strongSelf startFallbackPollLockedWithFilter:strongSelf.fallbackScFilter
                                                       config:strongSelf.fallbackScConfig
                                                        width:strongSelf.fallbackWidth
                                                       height:strongSelf.fallbackHeight
                                                          fps:2];
            }
        }
    });
}

- (void)handleNullPixelBufferSample:(CMSampleBufferRef)sampleBuffer API_AVAILABLE(macos(12.3)) {
    NSNumber *frameSt = nil;
    if (@available(macOS 12.3, *)) {
        CFArrayRef atts = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
        if (atts && CFArrayGetCount(atts) > 0) {
            NSDictionary *att = (__bridge NSDictionary *)CFArrayGetValueAtIndex(atts, 0);
            frameSt = att[SCStreamFrameInfoStatus];
        }
    }
    uint32_t nullCnt = atomic_fetch_add_explicit(&_nullPbLogCount, 1, memory_order_relaxed) + 1;
    if (nullCnt <= 5) {
        id_diag_log(
            "sc_null_pb",
            @"displayID=%u count=%u status=%@ tier=%u",
            self.displayID,
            nullCnt,
            frameSt ? frameSt.stringValue : @"nil",
            atomic_load_explicit(&_captureTier, memory_order_acquire)
        );
    }
    // SCFrameStatusSuspended (3) on a single window means WindowServer suspended live SCStream
    // delivery (typically because the window resides on another macOS Space). Kick off the 2fps
    // cross-Space snapshot fallback immediately while keeping SCStream alive for Space return.
    if (self.windowID != 0
        && frameSt != nil
        && frameSt.integerValue == 3
        && !atomic_exchange_explicit(&_windowFallbackActive, YES, memory_order_acq_rel)) {
        [self kickWindowFallbackPollForGen:atomic_load_explicit(&_generation, memory_order_acquire)];
    }
}

- (void)cancelWindowFallbackPollIfActive {
    // Native SCStream pixel buffer arrived on a single window: cancel cross-Space snapshot fallback
    // so on-screen windows run at full native SCStream FPS with zero snapshot overhead.
    if (self.windowID != 0 && atomic_exchange_explicit(&_windowFallbackActive, NO, memory_order_acq_rel)) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(self.lifecycleQueue, ^{
            @autoreleasepool {
                IDCaptureController *strongSelf = weakSelf;
                if (strongSelf && strongSelf.fallbackPollTimer) {
                    dispatch_source_cancel(strongSelf.fallbackPollTimer);
                    strongSelf.fallbackPollTimer = nil;
                }
            }
        });
    }
}

- (BOOL)shouldInspectAttachmentsForPbW:(uint32_t)pbW pbH:(uint32_t)pbH {
    return (self.windowID != 0)
        || !atomic_load_explicit(&_loggedFirstPb, memory_order_acquire)
        || pbW != self.encWidth
        || pbH != self.encHeight;
}

- (BOOL)detectWindowGeometryChangeWithScale:(double)scScaleFactor
                                contentRect:(CGRect)scContentRect
                            outScaleChanged:(BOOL *)outScaleChanged {
    BOOL scaleChanged = NO;
    if (scScaleFactor >= 0.75) {
        double clampedSf = id_clamp_window_scale(scScaleFactor);
        if (self.lastWindowScaleFactor < 0.75) {
            self.lastWindowScaleFactor = clampedSf;
        } else if (fabs(clampedSf - self.lastWindowScaleFactor) >= 0.25) {
            self.lastWindowScaleFactor = clampedSf;
            if (self.hiDPI >= 2) {
                scaleChanged = YES;
            }
        }
    }
    BOOL contentRectChanged = NO;
    if (scContentRect.size.width >= 32.0 && scContentRect.size.height >= 32.0) {
        if (self.lastWindowContentRect.size.width >= 32.0 && self.lastWindowContentRect.size.height >= 32.0) {
            if (fabs(scContentRect.size.width - self.lastWindowContentRect.size.width) >= 2.0
                || fabs(scContentRect.size.height - self.lastWindowContentRect.size.height) >= 2.0) {
                contentRectChanged = YES;
            }
        }
        self.lastWindowContentRect = scContentRect;
    }
    if (outScaleChanged) *outScaleChanged = scaleChanged;
    BOOL resizePending = atomic_load_explicit(&_windowResizePending, memory_order_acquire);
    return contentRectChanged
        || scaleChanged
        || (resizePending && (self.modeCheckCounter % 3 == 0))
        || (self.modeCheckCounter % 30 == 0);
}

- (void)armWindowResizeSettleTimer {
    int64_t settleMs = self.windowScaleRebuildPending ? 400LL : 200LL;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.queue);
    dispatch_source_set_timer(
        timer,
        dispatch_time(DISPATCH_TIME_NOW, settleMs * NSEC_PER_MSEC),
        DISPATCH_TIME_FOREVER,
        20LL * NSEC_PER_MSEC
    );
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(timer, ^{
        IDCaptureController *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (strongSelf.windowResizeTimer) {
            dispatch_source_cancel(strongSelf.windowResizeTimer);
            strongSelf.windowResizeTimer = nil;
        }
        if (id_ctrl_is_inactive(strongSelf)) {
            return;
        }
        uint32_t nextW = 0, nextH = 0;
        [strongSelf computeCapturePixelWidth:&nextW
                                      height:&nextH
                                logicalWidth:strongSelf.lastWindowLogW
                               logicalHeight:strongSelf.lastWindowLogH];
        BOOL needRebuild = strongSelf.windowScaleRebuildPending;
        uint64_t settleSeq = strongSelf.windowResizeSeq;
        strongSelf.windowScaleRebuildPending = NO;
        id_diag_log("sc_window_resize_settle", @"windowID=%u log=%ux%u -> pix=%ux%u rebuild=%d", strongSelf.windowID, strongSelf.lastWindowLogW, strongSelf.lastWindowLogH, nextW, nextH, needRebuild ? 1 : 0);
        [strongSelf applyWindowResizeWidth:nextW height:nextH forceRebuild:needRebuild seq:settleSeq];
    });
    dispatch_resume(timer);
    self.windowResizeTimer = timer;
}

- (BOOL)applyLiveWindowBounds:(CGRect)liveWinBounds scaleChanged:(BOOL)scaleChanged {
    uint32_t liveW = ((uint32_t)llround(liveWinBounds.size.width)) & ~1u;
    uint32_t liveH = ((uint32_t)llround(liveWinBounds.size.height)) & ~1u;
    if (liveW < 64 || liveH < 64) return NO;
    int32_t dw = abs((int)liveW - (int)self.lastWindowLogW);
    int32_t dh = abs((int)liveH - (int)self.lastWindowLogH);
    if (dw < 2 && dh < 2 && !scaleChanged) return NO;

    self.lastWindowLogW = liveW;
    self.lastWindowLogH = liveH;
    self.requestedLogicalW = liveW;
    self.requestedLogicalH = liveH;
    self.windowResizeSeq++;
    uint64_t mySeq = self.windowResizeSeq;
    if (scaleChanged) {
        self.windowScaleRebuildPending = YES;
    }
    os_unfair_lock_lock(&self->_boundsLock);
    self->_scDisplayFrame = liveWinBounds;
    os_unfair_lock_unlock(&self->_boundsLock);
    uint64_t nowNs = id_monotonic_ns();
    if (self.windowFreezeStartNs == 0) {
        self.windowFreezeStartNs = nowNs;
    }
    atomic_store_explicit(&_windowResizePending, YES, memory_order_release);
    if (self.windowResizeTimer) {
        dispatch_source_cancel(self.windowResizeTimer);
        self.windowResizeTimer = nil;
    }
    // Bounded max freeze: if a window resizes continuously for >=1s, force a
    // lightweight reconfigure immediately (respecting 350ms min interval).
    BOOL hitMaxFreeze = (nowNs - self.windowFreezeStartNs >= 1000000000ULL)
        && (nowNs - self.lastWindowReconfigNs >= 350000000ULL);
    if (hitMaxFreeze) {
        uint32_t nextW = 0, nextH = 0;
        [self computeCapturePixelWidth:&nextW
                                height:&nextH
                          logicalWidth:self.lastWindowLogW
                         logicalHeight:self.lastWindowLogH];
        BOOL needRebuild = self.windowScaleRebuildPending;
        self.windowScaleRebuildPending = NO;
        self.windowFreezeStartNs = 0;
        self.lastWindowReconfigNs = nowNs;
        id_diag_log("sc_window_resize_max_freeze", @"windowID=%u log=%ux%u -> pix=%ux%u rebuild=%d", self.windowID, self.lastWindowLogW, self.lastWindowLogH, nextW, nextH, needRebuild ? 1 : 0);
        [self applyWindowResizeWidth:nextW height:nextH forceRebuild:needRebuild seq:mySeq];
        return YES;
    }
    [self armWindowResizeSettleTimer];
    return YES;
}

- (BOOL)handleSingleWindowLiveResizeWithScale:(double)scScaleFactor contentRect:(CGRect)scContentRect {
    BOOL scaleChanged = NO;
    BOOL shouldQueryBounds = [self detectWindowGeometryChangeWithScale:scScaleFactor
                                                           contentRect:scContentRect
                                                       outScaleChanged:&scaleChanged];
    if (shouldQueryBounds) {
        CGRect liveWinBounds = CGRectZero;
        uint64_t qNowNs = id_monotonic_ns();
        BOOL allowAll = (self.lastWindowOptionAllNs == 0) || (qNowNs - self.lastWindowOptionAllNs >= 3000000000ULL);
        BOOL gotBounds = id_query_window_bounds_ex(self.windowID, &liveWinBounds, allowAll);
        if (!gotBounds && allowAll) {
            self.lastWindowOptionAllNs = qNowNs;
        }
        if (gotBounds) {
            self.windowMissingChecks = 0;
            if ([self applyLiveWindowBounds:liveWinBounds scaleChanged:scaleChanged]) {
                return YES;
            }
        } else {
            self.windowMissingChecks++;
            if (self.windowMissingChecks >= 2) {
                self.windowMissingChecks = 0;
                id_diag_log("sc_window_gone_in_stream", @"windowID=%u", self.windowID);
                [self notifyCaptureEndedLocked];
                return YES;
            }
        }
    }
    return atomic_load_explicit(&_windowResizePending, memory_order_acquire);
}

- (BOOL)tryRestoreVirtualDisplayModeWithModeLogW:(uint32_t)modeLogW
                                        modeLogH:(uint32_t)modeLogH
                                           modeW:(uint32_t)modeW
                                           modeH:(uint32_t)modeH {
    uint32_t wantLogW = self.requestedLogicalW;
    uint32_t wantLogH = self.requestedLogicalH;
    uint32_t scale = self.hiDPI >= 2 ? 2 : 1;
    uint32_t wantPixW = (wantLogW * scale) & ~1u;
    uint32_t wantPixH = (wantLogH * scale) & ~1u;
    BOOL inTopologyGuard = id_in_virtual_display_topology_guard_window();
    BOOL hidpiDroppedTo1x = (self.hiDPI >= 2
        && modeLogW == wantLogW
        && modeLogH == wantLogH
        && modeW == modeLogW
        && modeH == modeLogH);
    // Guard against macOS WindowServer switching this virtual display's mode when a
    // standalone/additional CGVirtualDisplay changes the DisplaySets topology (e.g.
    // 2048x1536 -> 1600x1200), or dropping a 2x HiDPI display back to 1x after wake.
    if ((inTopologyGuard || hidpiDroppedTo1x)
        && id_vd_mode_drifted(wantLogW, wantLogH, wantPixW, wantPixH, modeLogW, modeLogH, modeW, modeH)) {
        uint64_t nowNs = id_monotonic_ns();
        uint64_t prevHeal = atomic_load_explicit(&_lastScaleHealNs, memory_order_relaxed);
        if (nowNs - prevHeal > 350000000ULL
            && atomic_compare_exchange_strong_explicit(&_lastScaleHealNs, &prevHeal, nowNs, memory_order_acq_rel, memory_order_relaxed)) {
            id_diag_log(
                inTopologyGuard ? "mode_topology_restore" : "mode_hidpi_restore",
                @"displayID=%u modeLog=%ux%u modePix=%ux%u -> reassert %ux%u(%ux%u)",
                self.displayID, modeLogW, modeLogH, modeW, modeH, wantLogW, wantLogH, wantPixW, wantPixH
            );
            [self.virtualDisplay selectMatchingCGDisplayModeLogicalW:wantLogW logicalH:wantLogH];
            [self scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0];
        }
        return YES;
    }
    return NO;
}

- (BOOL)checkVirtualDisplayModeAutosync {
    uint32_t modeLogW = 0, modeLogH = 0, modeW = 0, modeH = 0;
    [self queryDisplayLogicalWidth:&modeLogW logicalHeight:&modeLogH pixelWidth:&modeW pixelHeight:&modeH];
    if (modeW < 320 || modeH < 240 || (modeW == self.lastModePixW && modeH == self.lastModePixH)) {
        return NO;
    }
    if ([self tryRestoreVirtualDisplayModeWithModeLogW:modeLogW modeLogH:modeLogH modeW:modeW modeH:modeH]) {
        return YES;
    }
    uint32_t targetW = modeW;
    uint32_t targetH = modeH;
    clamp_encoded_dimensions(&targetW, &targetH, self.maxPixelEdge);
    if (modeLogW >= 320 && modeLogH >= 240) {
        self.requestedLogicalW = modeLogW;
        self.requestedLogicalH = modeLogH;
    }
    self.lastModePixW = modeW;
    self.lastModePixH = modeH;
    id_diag_log("mode_autosync", @"modePix=%ux%u -> target=%ux%u", modeW, modeH, targetW, targetH);
    // Do NOT mutate encWidth/encHeight yet; pass 0x0 so restart queries live post-mode-apply
    // display dimensions without double-restarting if another mode change lands in 60ms.
    [self scheduleCaptureRestartAfterMs:60 targetW:0 targetH:0];
    return YES;
}

- (BOOL)tryHealFramePaddingWithPbW:(uint32_t)pbW
                               pbH:(uint32_t)pbH
                           effLogW:(uint32_t)effLogW
                           effLogH:(uint32_t)effLogH
                           scFrame:(CGRect)scFrame
                     scScaleFactor:(double)scScaleFactor {
    BOOL isWin = (self.windowID != 0);
    uint32_t minHealLogW = isWin ? 64u : 320u;
    uint32_t minHealLogH = isWin ? 64u : 240u;
    uint32_t minHealPixW = isWin ? 128u : 320u;
    uint32_t minHealPixH = isWin ? 96u : 240u;
    if (effLogW < minHealLogW || effLogH < minHealLogH || scScaleFactor < 0.5) {
        return NO;
    }
    // Single windows respect `self.hiDPI` (1x logical with SCCaptureResolutionNominal vs 2x Retina);
    // using raw `scScaleFactor` on `hiDPI=1` would falsely heal 1x -> 2x in a loop!
    double healScale = isWin ? id_window_effective_scale(scScaleFactor, scFrame, self.hiDPI) : scScaleFactor;
    uint32_t realPixW = ((uint32_t)llround((double)effLogW * healScale)) & ~1u;
    uint32_t realPixH = ((uint32_t)llround((double)effLogH * healScale)) & ~1u;
    uint32_t healW = MAX(minHealPixW, realPixW);
    uint32_t healH = MAX(minHealPixH, realPixH);
    clamp_encoded_dimensions_min(&healW, &healH, self.maxPixelEdge, minHealPixW, minHealPixH);
    if (!id_needs_padding_heal(isWin, pbW, pbH, realPixW, realPixH, healW, healH, minHealPixW, minHealPixH)) {
        return NO;
    }
    uint64_t nowNs = id_monotonic_ns();
    uint64_t prevHeal = atomic_load_explicit(&_lastScaleHealNs, memory_order_relaxed);
    if (nowNs - prevHeal > 3000000000ULL
        && atomic_compare_exchange_strong_explicit(&_lastScaleHealNs, &prevHeal, nowNs, memory_order_acq_rel, memory_order_relaxed)) {
        if (isWin) {
            self.lastWindowScaleFactor = id_clamp_window_scale(scScaleFactor);
        }
        id_diag_log("sc_padding_heal", @"displayID=%u windowID=%u pb=%ux%u realPix=%ux%u scale=%.2f -> heal=%ux%u", self.displayID, self.windowID, pbW, pbH, realPixW, realPixH, healScale, healW, healH);
        [self scheduleCaptureRestartAfterMs:80 targetW:healW targetH:healH attempt:0];
        return YES;
    }
    return NO;
}

- (void)tryHealVirtualDisplayScaleMismatchWithEffLogW:(uint32_t)effLogW
                                              effLogH:(uint32_t)effLogH
                                        scScaleFactor:(double)scScaleFactor {
    // Self-heal if macOS WindowServer defaulted the virtual display onto a non-integer or 1x mode
    // (e.g. 800x1066 instead of 768x1024@2x in portrait) after SCStream started.
    if (!self.virtualDisplay || self.hiDPI < 2) return;
    uint32_t reqW = self.requestedLogicalW;
    uint32_t reqH = self.requestedLogicalH;
    BOOL scaleTooLow = (scScaleFactor > 0.0 && scScaleFactor < 1.5);
    BOOL boundsMismatch = (effLogW >= 320 && effLogH >= 240 && reqW >= 320 && reqH >= 240 && (effLogW != reqW || effLogH != reqH));
    if (!scaleTooLow && !boundsMismatch) return;

    uint64_t nowNs = id_monotonic_ns();
    uint64_t prevHeal = atomic_load_explicit(&_lastScaleHealNs, memory_order_relaxed);
    if (nowNs - prevHeal > 5000000000ULL
        && atomic_compare_exchange_strong_explicit(&_lastScaleHealNs, &prevHeal, nowNs, memory_order_acq_rel, memory_order_relaxed)) {
        id_diag_log("vd_scale_mismatch", @"displayID=%u req=%ux%u bounds=%ux%u scaleFactor=%.2f -> reasserting HiDPI", self.displayID, reqW, reqH, effLogW, effLogH, scScaleFactor);
        __weak typeof(self) weakSelf = self;
        dispatch_async(self.lifecycleQueue, ^{
            IDCaptureController *strongSelf = weakSelf;
            if (id_ctrl_is_inactive(strongSelf)) return;
            if (strongSelf.virtualDisplay && [strongSelf.virtualDisplay selectMatchingCGDisplayModeLogicalW:reqW logicalH:reqH]) {
                [strongSelf scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0];
            }
        });
    }
}

- (BOOL)handleFrameGeometryChangeWithPb:(CVPixelBufferRef)pb
                                    pbW:(uint32_t)pbW
                                    pbH:(uint32_t)pbH
                                firstPb:(BOOL)firstPb
                          scScaleFactor:(double)scScaleFactor
                         scContentScale:(double)scContentScale
                          scContentRect:(CGRect)scContentRect {
    CGRect bounds = CGDisplayBounds(self.displayID);
    os_unfair_lock_lock(&self->_boundsLock);
    CGRect scFrame = self->_scDisplayFrame;
    os_unfair_lock_unlock(&self->_boundsLock);
    uint32_t logW = 0, logH = 0, pixW = 0, pixH = 0;
    [self queryDisplayLogicalWidth:&logW logicalHeight:&logH pixelWidth:&pixW pixelHeight:&pixH];
    id_diag_log(
        "sc_frame_geometry",
        @"displayID=%u pb=%ux%u fmt=0x%08x enc=%ux%u modeLog=%ux%u modePix=%ux%u bounds=%.0fx%.0f scFrame=(%.0f,%.0f %.0fx%.0f) contentRect=(%.0f,%.0f %.0fx%.0f) scaleFactor=%.2f contentScale=%.2f hiDPI=%u",
        self.displayID,
        pbW,
        pbH,
        (unsigned int)CVPixelBufferGetPixelFormatType(pb),
        self.encWidth,
        self.encHeight,
        logW,
        logH,
        pixW,
        pixH,
        bounds.size.width,
        bounds.size.height,
        scFrame.origin.x,
        scFrame.origin.y,
        scFrame.size.width,
        scFrame.size.height,
        scContentRect.origin.x,
        scContentRect.origin.y,
        scContentRect.size.width,
        scContentRect.size.height,
        scScaleFactor,
        scContentScale,
        self.hiDPI
    );
    // Detect ScreenCaptureKit right/bottom black padding or 1/4 quadrant scale mismatch:
    // when the CVPixelBuffer diverges from the actual rendered backing pixels (`scFrame * scScaleFactor`),
    // restart the stream at the exact backing pixel size (rebuilding SCContentFilter + SCStream).
    uint32_t effLogW = (self.windowID == 0 && bounds.size.width >= 320.0)
        ? (uint32_t)llround(bounds.size.width)
        : (uint32_t)llround(scFrame.size.width);
    uint32_t effLogH = (self.windowID == 0 && bounds.size.height >= 240.0)
        ? (uint32_t)llround(bounds.size.height)
        : (uint32_t)llround(scFrame.size.height);
    if (firstPb) {
        if ([self tryHealFramePaddingWithPbW:pbW pbH:pbH effLogW:effLogW effLogH:effLogH scFrame:scFrame scScaleFactor:scScaleFactor]) {
            return YES;
        }
        [self tryHealVirtualDisplayScaleMismatchWithEffLogW:effLogW effLogH:effLogH scScaleFactor:scScaleFactor];
    }
    return NO;
}

- (BOOL)ensureEncoderMatchesPbW:(uint32_t)pbW pbH:(uint32_t)pbH minW:(uint32_t)encMinW minH:(uint32_t)encMinH {
    if (pbW >= encMinW && pbH >= encMinH && (pbW != self.encWidth || pbH != self.encHeight || !self.vtSession)) {
        if (![self createEncoderWidth:pbW height:pbH]) {
            [self scheduleCaptureRestartAfterMs:1000 targetW:pbW targetH:pbH attempt:1];
            return NO;
        }
    }
    return YES;
}

- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer ofType:(SCStreamOutputType)type API_AVAILABLE(macos(12.3)) {
    (void)stream;
    if (id_ctrl_stopped_or_sleeping(self) || type != SCStreamOutputTypeScreen) return;
    CVPixelBufferRef pb = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (!pb) {
        [self handleNullPixelBufferSample:sampleBuffer];
        return;
    }

    [self cancelWindowFallbackPollIfActive];

    uint32_t pbW = (uint32_t)CVPixelBufferGetWidth(pb) & ~1u;
    uint32_t pbH = (uint32_t)CVPixelBufferGetHeight(pb) & ~1u;
    double scScaleFactor = 0.0;
    double scContentScale = 0.0;
    CGRect scContentRect = CGRectZero;
    if ([self shouldInspectAttachmentsForPbW:pbW pbH:pbH]) {
        if (@available(macOS 12.3, *)) {
            [self extractSCFrameAttachments:sampleBuffer
                                scaleFactor:&scScaleFactor
                               contentScale:&scContentScale
                                contentRect:&scContentRect];
        }
    }

    // Single-window capture: detect live window resize via zero-IPC SCStreamFrameInfoContentRect
    // (plus 1Hz WindowServer heartbeat) and apply via lightweight updateConfiguration: 200ms after
    // drag settles, with a 1s max-freeze cap so continuously animated windows never stall forever.
    self.modeCheckCounter++;
    if (self.windowID != 0 && [self handleSingleWindowLiveResizeWithScale:scScaleFactor contentRect:scContentRect]) {
        return;
    }

    // Periodically check if the user changed the virtual display's resolution in macOS System Settings.
    if (self.virtualDisplay && (self.modeCheckCounter % 15 == 0) && [self checkVirtualDisplayModeAutosync]) {
        return;
    }

    BOOL firstPb = !atomic_exchange_explicit(&_loggedFirstPb, YES, memory_order_acq_rel);
    if ((firstPb || pbW != self.encWidth || pbH != self.encHeight)
        && [self handleFrameGeometryChangeWithPb:pb
                                             pbW:pbW
                                             pbH:pbH
                                         firstPb:firstPb
                                   scScaleFactor:scScaleFactor
                                  scContentScale:scContentScale
                                   scContentRect:scContentRect]) {
        return;
    }

    uint32_t encMinW = self.windowID != 0 ? 128u : 320u;
    uint32_t encMinH = self.windowID != 0 ? 96u : 240u;
    if (![self ensureEncoderMatchesPbW:pbW pbH:pbH minW:encMinW minH:encMinH]) {
        return;
    }

    [self encodePixelBuffer:pb];
}

- (BOOL)tryReconfigureFastPathWidth:(uint32_t)w
                             height:(uint32_t)h
                                fps:(uint32_t)fps
                        bitrateMbps:(uint32_t)bitrateMbps
                              hiDPI:(uint32_t)hiDPI
                       maxPixelEdge:(uint32_t)maxPixelEdge {
    // Fast path: when logical resolution & HiDPI scale are unchanged and the virtual display is
    // already online, update FPS/bitrate/maxPixelEdge in-place without mutating or recreating
    // CGVirtualDisplay (eliminates unnecessary displayID churn and desktop flicker).
    __block BOOL sameGeometryAndOnline = NO;
    __block uint32_t curHiDPI = self.hiDPI;
    dispatch_sync(self.queue, ^{
        if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
        uint32_t normHiDPI = hiDPI >= 2 ? 2 : (hiDPI == 1 ? 1 : self.hiDPI);
        curHiDPI = normHiDPI;
        if ([self isVirtualDisplayCurrentlyOnline]
            && w == self.requestedLogicalW
            && h == self.requestedLogicalH
            && normHiDPI == self.hiDPI) {
            sameGeometryAndOnline = YES;
        }
    });
    if (sameGeometryAndOnline
        && [self updateStreamFps:fps bitrateMbps:bitrateMbps maxPixelEdge:maxPixelEdge]) {
        id_diag_log("reconfigure_fast_path", @"displayID=%u req=%ux%u hiDPI=%u fps=%u br=%uM maxEdge=%u",
                    self.displayID, w, h, curHiDPI, fps, bitrateMbps, maxPixelEdge);
        return YES;
    }
    return NO;
}

- (BOOL)applyVirtualDisplayReconfigureWidth:(uint32_t)w
                                     height:(uint32_t)h
                         orientationChanged:(BOOL)orientationChanged
                                expectedGen:(uint64_t)myGen {
    self.virtualDisplay.hiDPI = self.hiDPI;
    if (orientationChanged) {
        // Recreate immediately on portrait<->landscape flips so CGVirtualDisplayDescriptor's
        // physical `sizeInMillimeters` matches the new orientation cleanly (avoids WindowServer
        // defaulting portrait displays to non-integer 800x1066 scaled modes).
        id_diag_log("vd_reconfigure_orientation_recreate", @"req=%ux%u hiDPI=%u", w, h, self.hiDPI);
        [self ensureVirtualDisplayOnlineForceRecreate:YES];
        return YES;
    }
    [self.virtualDisplay applyWidth:w height:h];
    // Wait up to 640ms for WindowServer to commit the EXACT new pixel & logical dimensions.
    // Re-select CGDisplayMode during polling (falling back to child helper when in-process
    // CGDisplayCopyAllDisplayModes returns NULL), and verify both mode & bounds.
    uint32_t reselectMask = (1u << 0) | (1u << 2) | (1u << 5) | (1u << 9) | (1u << 13);
    int waitSt = id_ctrl_wait_vd_mode(self, self.virtualDisplay, w, h, 16, reselectMask, myGen, YES);
    if (waitSt < 0) return NO;
    if (waitSt == 0 && !atomic_load_explicit(&self->_stopped, memory_order_acquire)) {
        uint32_t expectedW = (w * self.hiDPI) & ~1u;
        uint32_t expectedH = (h * self.hiDPI) & ~1u;
        id_diag_log("vd_reconfigure_fallback_recreate", @"req=%ux%u hiDPI=%u expectedPix=%ux%u", w, h, self.hiDPI, expectedW, expectedH);
        [self ensureVirtualDisplayOnlineForceRecreate:YES];
    }
    return YES;
}

- (BOOL)applyReconfigureOnQueueWidth:(uint32_t)w
                              height:(uint32_t)h
                                 fps:(uint32_t)fps
                         bitrateMbps:(uint32_t)bitrateMbps
                               hiDPI:(uint32_t)hiDPI
                        maxPixelEdge:(uint32_t)maxPixelEdge
                         expectedGen:(uint64_t)myGen
                             outPixW:(uint32_t *)outPixW
                             outPixH:(uint32_t *)outPixH {
    __block uint32_t pixW = w, pixH = h;
    __block BOOL encOk = NO;
    dispatch_sync(self.queue, ^{
        if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
        BOOL orientationChanged = (self.requestedLogicalW >= 320 && self.requestedLogicalH >= 240)
            && ((self.requestedLogicalW > self.requestedLogicalH) != (w > h));
        self.requestedLogicalW = w;
        self.requestedLogicalH = h;
        if (fps > 0) self.fps = fps;
        if (bitrateMbps > 0) self.bitrateMbps = bitrateMbps;
        if (hiDPI >= 1) self.hiDPI = hiDPI >= 2 ? 2 : 1;
        if (maxPixelEdge >= 320) self.maxPixelEdge = maxPixelEdge;

        if (self.virtualDisplay
            && ![self applyVirtualDisplayReconfigureWidth:w height:h orientationChanged:orientationChanged expectedGen:myGen]) {
            return;
        }

        [self computeCapturePixelWidth:&pixW height:&pixH logicalWidth:w logicalHeight:h];
        id_diag_log(
            "reconfigure_computed",
            @"req=%ux%u fps=%u br=%uM hiDPI=%u modePix=%ux%u targetPix=%ux%u maxEdge=%u",
            w,
            h,
            self.fps,
            self.bitrateMbps,
            self.hiDPI,
            self.lastModePixW,
            self.lastModePixH,
            pixW,
            pixH,
            self.maxPixelEdge
        );
        encOk = [self createEncoderWidth:pixW height:pixH];
        if (encOk && atomic_load_explicit(&self->_paused, memory_order_acquire)) {
            uint64_t packed = ((uint64_t)pixW << 32) | (uint64_t)pixH;
            atomic_store_explicit(&self->_atomicSize, packed, memory_order_release);
        }
    });
    if (outPixW) *outPixW = pixW;
    if (outPixH) *outPixH = pixH;
    return encOk;
}

- (BOOL)reconfigureWidth:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps bitrateMbps:(uint32_t)bitrateMbps hiDPI:(uint32_t)hiDPI maxPixelEdge:(uint32_t)maxPixelEdge {
    w &= ~1u;
    h &= ~1u;
    if (w < 320 || h < 240) return NO;
    if (atomic_load_explicit(&_stopped, memory_order_acquire)) return NO;

    if ([self tryReconfigureFastPathWidth:w height:h fps:fps bitrateMbps:bitrateMbps hiDPI:hiDPI maxPixelEdge:maxPixelEdge]) {
        return YES;
    }

    uint64_t myGen = atomic_fetch_add_explicit(&_generation, 1, memory_order_acq_rel) + 1;
    __block BOOL ok = NO;
    dispatch_sync(self.lifecycleQueue, ^{
        @autoreleasepool {
            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;

            // Stop the old SCStream before mutating CGVirtualDisplay mode/HiDPI, then rebuild
            // SCContentFilter + SCStream afterwards so macOS HiDPI scale changes never clip to 1/4.
            [self stopScreenCaptureKitLocked];

            uint32_t pixW = w, pixH = h;
            BOOL encOk = [self applyReconfigureOnQueueWidth:w
                                                     height:h
                                                        fps:fps
                                                bitrateMbps:bitrateMbps
                                                      hiDPI:hiDPI
                                               maxPixelEdge:maxPixelEdge
                                                expectedGen:myGen
                                                    outPixW:&pixW
                                                    outPixH:&pixH];

            if (atomic_load_explicit(&self->_paused, memory_order_acquire)) {
                // Keep SCStream stopped while paused; new encoder & virtual display mode will take
                // effect cleanly when `id_macos_capture_set_paused(0)` resumes capture.
                ok = encOk;
            } else {
                if (encOk && id_ctrl_can_continue_restart(self, myGen)) {
                    ok = [self startScreenCaptureKitLockedWithWidth:pixW height:pixH];
                }
                if (!ok && id_ctrl_can_continue_restart(self, myGen)) {
                    [self scheduleCaptureRestartAfterMs:800 targetW:pixW targetH:pixH attempt:1];
                }
            }
            id_diag_log("reconfigure_done", @"req=%ux%u hiDPI=%u targetPix=%ux%u ok=%d", w, h, self.hiDPI, pixW, pixH, ok ? 1 : 0);
        }
    });
    return ok;
}

- (void)applyMotionEncoderBitratePropsLocked {
    if (!self.vtSession) return;
    // Keep `ExpectedFrameRate` pinned to the session's creation value so `Main_AutoLevel`
    // never alters H.264 SPS `level_idc` / VUI timing mid-stream during ABR or unfocused FPS
    // transitions (which would otherwise force legacy iDisplay to reset its decoder and flash).
    int32_t fpsVal = (int32_t)(self.fps > 0 ? self.fps : 30);
    if (!self.allIntra) {
        int32_t keyInterval = self.useVirtualDisplay ? MAX(30, fpsVal * 8) : MAX(30, fpsVal * 2);
        CFNumberRef kfNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &keyInterval);
        if (kfNum) {
            VTSessionSetProperty(self.vtSession, kVTCompressionPropertyKey_MaxKeyFrameInterval, kfNum);
            CFRelease(kfNum);
        }
    }
    int32_t bitrate = (int32_t)((self.bitrateMbps > 0 ? self.bitrateMbps : 16) * 1000000);
    CFNumberRef brNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bitrate);
    if (brNum) {
        VTSessionSetProperty(self.vtSession, kVTCompressionPropertyKey_AverageBitRate, brNum);
        CFRelease(brNum);
    }
    int64_t peakBytesPerSec = ((int64_t)bitrate / 8) * 3;
    NSArray *dataRateLimits = @[@(peakBytesPerSec), @(1.0)];
    VTSessionSetProperty(self.vtSession, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFArrayRef)dataRateLimits);

    int32_t motionMaxQp = (self.bitrateMbps >= 28) ? 23
                        : (self.bitrateMbps >= 20) ? 25
                        : (self.bitrateMbps >= 12) ? 28
                        : (self.bitrateMbps >= 6)  ? 32
                        : (self.bitrateMbps >= 4)  ? 36
                        : 40;
    CFNumberRef qpNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &motionMaxQp);
    if (qpNum) {
        VTSessionSetProperty(self.vtSession, CFSTR("MaxAllowedFrameQP"), qpNum);
        CFRelease(qpNum);
    }
}

- (void)rollbackStreamParamsFps:(uint32_t)prevFps
                    bitrateMbps:(uint32_t)prevBitrate
                   maxPixelEdge:(uint32_t)prevMaxEdge {
    dispatch_sync(self.queue, ^{
        if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
        self.fps = prevFps;
        self.bitrateMbps = prevBitrate;
        self.maxPixelEdge = prevMaxEdge;
        [self applyMotionEncoderBitratePropsLocked];
    });
}

- (BOOL)stageStreamParamsOnQueueFps:(uint32_t)fps
                        bitrateMbps:(uint32_t)bitrateMbps
                       maxPixelEdge:(uint32_t)maxPixelEdge
                            outPixW:(uint32_t *)outPixW
                            outPixH:(uint32_t *)outPixH
                          outEffFps:(uint32_t *)outEffFps
                      outEffMaxEdge:(uint32_t *)outEffMaxEdge
                         outPrevFps:(uint32_t *)outPrevFps
                     outPrevBitrate:(uint32_t *)outPrevBitrate
                     outPrevMaxEdge:(uint32_t *)outPrevMaxEdge {
    __block uint32_t newPixW = 0, newPixH = 0;
    __block BOOL needStreamUpdate = NO;
    __block uint32_t effFps = 30;
    __block uint32_t effMaxEdge = 0;
    __block uint32_t savedPrevFps = 30;
    __block uint32_t savedPrevBitrate = 16;
    __block uint32_t savedPrevMaxEdge = 0;
    dispatch_sync(self.queue, ^{
        if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
        uint32_t prevEncW = self.encWidth;
        uint32_t prevEncH = self.encHeight;
        savedPrevFps = self.fps;
        savedPrevBitrate = self.bitrateMbps;
        savedPrevMaxEdge = self.maxPixelEdge;
        if (fps > 0) self.fps = fps;
        if (bitrateMbps > 0) self.bitrateMbps = bitrateMbps;
        if (maxPixelEdge >= 320) self.maxPixelEdge = maxPixelEdge;
        effFps = id_effective_fps(self.fps);
        effMaxEdge = self.maxPixelEdge;

        uint32_t minW = self.windowID != 0 ? 128u : 320u;
        uint32_t minH = self.windowID != 0 ? 96u : 240u;
        uint32_t logW = id_default_logical_dim(self.requestedLogicalW, minW, self.windowID != 0 ? 640u : 1024u);
        uint32_t logH = id_default_logical_dim(self.requestedLogicalH, minH, self.windowID != 0 ? 480u : 768u);
        [self computeCapturePixelWidth:&newPixW height:&newPixH logicalWidth:logW logicalHeight:logH];
        uint32_t scFps = atomic_load_explicit(&self->_scConfiguredFps, memory_order_acquire);
        // Only reconfigure SCStream when pixel dimensions change or target FPS exceeds SCStream's
        // configured capture rate; lower FPS (unfocused focus-halving / ABR step-down) is paced
        // cleanly before VTCompressionSession with zero SCStream stall.
        needStreamUpdate = (newPixW != prevEncW || newPixH != prevEncH || (scFps > 0 && effFps > scFps));
        // Apply bitrate/QP immediately on existing encoder so even before SCStream switches, bitrate drops cleanly.
        [self applyMotionEncoderBitratePropsLocked];
    });
    if (outPixW) *outPixW = newPixW;
    if (outPixH) *outPixH = newPixH;
    if (outEffFps) *outEffFps = effFps;
    if (outEffMaxEdge) *outEffMaxEdge = effMaxEdge;
    if (outPrevFps) *outPrevFps = savedPrevFps;
    if (outPrevBitrate) *outPrevBitrate = savedPrevBitrate;
    if (outPrevMaxEdge) *outPrevMaxEdge = savedPrevMaxEdge;
    return needStreamUpdate;
}

- (void)computeWindowConfigFromFrame:(CGRect)cachedScFrame
                            maxEdge:(uint32_t)effMaxEdge
                               cfgW:(uint32_t *)ioCfgW
                               cfgH:(uint32_t *)ioCfgH {
    double winScale = id_window_effective_scale(self.lastWindowScaleFactor, cachedScFrame, self.hiDPI);
    uint32_t lw = cachedScFrame.size.width >= 64.0 ? (((uint32_t)llround(cachedScFrame.size.width)) & ~1u) : self.lastWindowLogW;
    uint32_t lh = cachedScFrame.size.height >= 64.0 ? (((uint32_t)llround(cachedScFrame.size.height)) & ~1u) : self.lastWindowLogH;
    id_compute_window_capture_pixels(ioCfgW, ioCfgH, lw, lh, winScale, effMaxEdge);
}

- (BOOL)applySCStreamConfigurationSync:(SCStreamConfiguration *)cfg
                                effFps:(uint32_t)effFps
                               newPixW:(uint32_t)newPixW
                               newPixH:(uint32_t)newPixH API_AVAILABLE(macos(12.3)) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *updErr = nil;
    [self.scStream updateConfiguration:cfg completionHandler:^(NSError * _Nullable error) {
        updErr = error;
        dispatch_semaphore_signal(sem);
    }];
    long waitRes = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
    if (waitRes != 0 || updErr != nil) {
        id_diag_log("abr_sc_update_err", @"timeout=%d err=%@", waitRes != 0 ? 1 : 0, updErr ? updErr.localizedDescription : @"none");
        [self scheduleCaptureRestartAfterMs:200 targetW:newPixW targetH:newPixH attempt:0];
        return NO;
    }
    atomic_store_explicit(&self->_scConfiguredFps, effFps, memory_order_release);
    return YES;
}

// Lightweight ABR fast-path: dynamically updates bitrate/QP in-place (zero flicker) or scales
// SCStream capture pixel dimensions & FPS via `updateConfiguration:` WITHOUT touching CGVirtualDisplay!
- (BOOL)updateStreamFps:(uint32_t)fps bitrateMbps:(uint32_t)bitrateMbps maxPixelEdge:(uint32_t)maxPixelEdge {
    if (id_ctrl_stopped_or_sleeping(self)) {
        return NO;
    }
    uint32_t newPixW = 0, newPixH = 0;
    uint32_t effFps = 30;
    __block uint32_t effMaxEdge = 0;
    uint32_t savedPrevFps = 30;
    uint32_t savedPrevBitrate = 16;
    uint32_t savedPrevMaxEdge = 0;
    BOOL needStreamUpdate = [self stageStreamParamsOnQueueFps:fps
                                                  bitrateMbps:bitrateMbps
                                                 maxPixelEdge:maxPixelEdge
                                                      outPixW:&newPixW
                                                      outPixH:&newPixH
                                                    outEffFps:&effFps
                                                outEffMaxEdge:&effMaxEdge
                                                   outPrevFps:&savedPrevFps
                                               outPrevBitrate:&savedPrevBitrate
                                               outPrevMaxEdge:&savedPrevMaxEdge];

    id_diag_log(
        "abr_stream_update",
        @"fps=%u br=%uM maxEdge=%u targetPix=%ux%u scUpdate=%d",
        effFps,
        self.bitrateMbps,
        self.maxPixelEdge,
        newPixW,
        newPixH,
        needStreamUpdate ? 1 : 0
    );

    if (!needStreamUpdate) {
        return YES;
    }
    uint32_t minPixW = self.windowID != 0 ? 128u : 320u;
    uint32_t minPixH = self.windowID != 0 ? 96u : 240u;
    if (newPixW < minPixW || newPixH < minPixH) {
        [self rollbackStreamParamsFps:savedPrevFps bitrateMbps:savedPrevBitrate maxPixelEdge:savedPrevMaxEdge];
        return NO;
    }

    __block BOOL ok = YES;
    if (@available(macOS 12.3, *)) {
        dispatch_sync(self.lifecycleQueue, ^{
            @autoreleasepool {
                if (id_ctrl_stopped_or_sleeping(self)) {
                    ok = NO;
                    return;
                }
                if (atomic_load_explicit(&self->_paused, memory_order_acquire)) {
                    // Stream is intentionally paused; new fps/bitrate/maxPixelEdge were saved on
                    // `self.queue` and will be applied cleanly when `set_paused(0)` resumes capture.
                    uint64_t packed = ((uint64_t)newPixW << 32) | (uint64_t)newPixH;
                    atomic_store_explicit(&self->_atomicSize, packed, memory_order_release);
                    ok = YES;
                    return;
                }
                uint32_t curTier = atomic_load_explicit(&self->_captureTier, memory_order_acquire);
                if (curTier >= 2) {
                    [self scheduleCaptureRestartAfterMs:50 targetW:newPixW targetH:newPixH attempt:0];
                    ok = YES;
                    return;
                }
                if (!self.scStream) {
                    ok = NO;
                    return;
                }
                os_unfair_lock_lock(&self->_boundsLock);
                CGRect cachedScFrame = self->_scDisplayFrame;
                os_unfair_lock_unlock(&self->_boundsLock);
                uint32_t cfgW = newPixW;
                uint32_t cfgH = newPixH;
                if (self.windowID != 0) {
                    [self computeWindowConfigFromFrame:cachedScFrame maxEdge:effMaxEdge cfgW:&cfgW cfgH:&cfgH];
                } else {
                    fit_capture_to_sc_frame(&cfgW, &cfgH, cachedScFrame, self.hiDPI, effMaxEdge);
                }

                SCStreamConfiguration *cfg = [self buildSCStreamConfigWithWidth:cfgW
                                                                         height:cfgH
                                                                            fps:effFps
                                                                        scFrame:cachedScFrame
                                                                           tier:curTier];
                ok = [self applySCStreamConfigurationSync:cfg effFps:effFps newPixW:newPixW newPixH:newPixH];
            }
        });
    }
    if (!ok) {
        // Roll back cached stream parameters so caller retries do not short-circuit `needStreamUpdate == NO`.
        [self rollbackStreamParamsFps:savedPrevFps bitrateMbps:savedPrevBitrate maxPixelEdge:savedPrevMaxEdge];
    }
    return ok;
}

- (BOOL)updateShowCursor:(BOOL)show {
    if (atomic_load_explicit(&_stopped, memory_order_acquire)) return NO;
    __block BOOL ok = YES;
    dispatch_sync(self.lifecycleQueue, ^{
        @autoreleasepool {
            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) {
                ok = NO;
                return;
            }
            BOOL prevShow = atomic_exchange_explicit(&self->_atomicShowCursor, show, memory_order_acq_rel);
            BOOL changed = (prevShow != show);
            __block uint32_t curPixW = 0, curPixH = 0;
            uint32_t minW = self.windowID != 0 ? 128u : 320u;
            uint32_t minH = self.windowID != 0 ? 96u : 240u;
            dispatch_sync(self.queue, ^{
                self.showCursor = show;
                uint32_t logW = self.requestedLogicalW >= (self.windowID != 0 ? 64u : 320u) ? self.requestedLogicalW : 1024;
                uint32_t logH = self.requestedLogicalH >= (self.windowID != 0 ? 64u : 240u) ? self.requestedLogicalH : 768;
                [self computeCapturePixelWidth:&curPixW height:&curPixH logicalWidth:logW logicalHeight:logH];
            });
            if (!changed || curPixW < minW || curPixH < minH) {
                id_diag_log("cursor_show_update", @"show=%d changed=%d restarted=0 ok=1", show ? 1 : 0, changed ? 1 : 0);
                return;
            }
            if (@available(macOS 12.3, *)) {
                if (atomic_load_explicit(&self->_sleeping, memory_order_acquire)
                    || atomic_load_explicit(&self->_paused, memory_order_acquire)
                    || !self.scStream) {
                    id_diag_log("cursor_show_update", @"show=%d changed=1 restarted=0 deferred=1 ok=1", show ? 1 : 0);
                    return;
                }
                // ScreenCaptureKit's `updateConfiguration:` silently ignores `showsCursor` toggles
                // after `startCapture` on macOS 13-15+ (leaving `showsCursor=NO` when toggling
                // `client_cursor: true -> false`, or double cursors on `false -> true`).
                // Recreate only `SCStream` (keeping `CGVirtualDisplay` and `vtSession` intact, so
                // there is zero monitor churn or resolution flicker) to reliably apply `showsCursor`.
                [self stopScreenCaptureKitLocked];
                atomic_store_explicit(&self->_forceNextKeyframe, YES, memory_order_release);
                ok = [self startScreenCaptureKitLockedWithWidth:curPixW height:curPixH];
                id_diag_log("cursor_show_update", @"show=%d changed=1 restarted=1 pix=%ux%u ok=%d", show ? 1 : 0, curPixW, curPixH, ok ? 1 : 0);
                if (!ok
                    && !atomic_load_explicit(&self->_stopped, memory_order_acquire)
                    && !atomic_load_explicit(&self->_sleeping, memory_order_acquire)
                    && !atomic_load_explicit(&self->_paused, memory_order_acquire)) {
                    [self scheduleCaptureRestartAfterMs:200 targetW:curPixW targetH:curPixH attempt:0];
                }
            }
        }
    });
    return ok;
}

- (BOOL)resizeWidth:(uint32_t)w height:(uint32_t)h {
    return [self reconfigureWidth:w height:h fps:self.fps bitrateMbps:self.bitrateMbps hiDPI:self.hiDPI maxPixelEdge:self.maxPixelEdge];
}

static void id_release_capture_sleep_assertions(IDCaptureController *ctrl);
static void id_unregister_active_virtual_controller(IDCaptureController *ctrl);

- (void)stop {
    atomic_store_explicit(&_stopped, YES, memory_order_release);
    atomic_fetch_add_explicit(&_generation, 1, memory_order_acq_rel);

    if (_powerNotifier) {
        IODeregisterForSystemPower(&_powerNotifier);
        _powerNotifier = 0;
    }
    if (_powerNotifyPort) {
        IONotificationPortDestroy(_powerNotifyPort);
        _powerNotifyPort = NULL;
    }

    if (self.flushTimer) {
        dispatch_source_cancel(self.flushTimer);
        self.flushTimer = nil;
    }
    if (self.refineTimer) {
        dispatch_source_cancel(self.refineTimer);
        self.refineTimer = nil;
    }

    // Serialize teardown on lifecycleQueue BEFORE closing _powerPort so any in-flight power
    // callback completes cleanly and calls IOAllowPowerChange on a valid port.
    if (self.lifecycleQueue) {
        dispatch_sync(self.lifecycleQueue, ^{
            [self stopScreenCaptureKitLocked];
        });
    } else {
        [self stopScreenCaptureKitLocked];
    }

    if (_powerPort) {
        IOServiceClose(_powerPort);
        _powerPort = 0;
    }

    // Drain self.queue, cancel windowResizeTimer strictly on self.queue (where sample/timer
    // handlers mutate it), and invalidate both VideoToolbox sessions BEFORE clearing callbackCtx
    // so Rust can safely free `tx_box` with zero UAF or timer over-release risk.
    if (self.queue) {
        dispatch_sync(self.queue, ^{
            if (self.windowResizeTimer) {
                dispatch_source_cancel(self.windowResizeTimer);
                self.windowResizeTimer = nil;
            }
            [self destroyEncoders];
        });
    } else {
        if (self.windowResizeTimer) {
            dispatch_source_cancel(self.windowResizeTimer);
            self.windowResizeTimer = nil;
        }
        [self destroyEncoders];
    }

    self.callback = NULL;
    self.callbackCtx = NULL;

    id_release_capture_sleep_assertions(self);
    if (self.virtualDisplay) {
        id_mark_virtual_display_topology_change();
    }
    id_unregister_active_virtual_controller(self);
    self.virtualDisplay = nil;
    @synchronized(self) {
        if (self.unlockRunLoop) {
            CFRunLoopStop(self.unlockRunLoop);
        }
    }
    self.unlockObserverThread = nil;
}
@end

static os_unfair_lock gActiveVirtualControllersLock = OS_UNFAIR_LOCK_INIT;
static NSHashTable<IDCaptureController *> *gActiveVirtualControllers = nil;
static NSHashTable<IDVirtualDisplayWrapper *> *gActiveStandaloneVirtualDisplays = nil;

static void id_register_active_virtual_controller(IDCaptureController *ctrl) {
    if (!ctrl) return;
    os_unfair_lock_lock(&gActiveVirtualControllersLock);
    if (!gActiveVirtualControllers) {
        gActiveVirtualControllers = [NSHashTable weakObjectsHashTable];
    }
    [gActiveVirtualControllers addObject:ctrl];
    os_unfair_lock_unlock(&gActiveVirtualControllersLock);
}

static void id_unregister_active_virtual_controller(IDCaptureController *ctrl) {
    if (!ctrl) return;
    os_unfair_lock_lock(&gActiveVirtualControllersLock);
    if (gActiveVirtualControllers) {
        [gActiveVirtualControllers removeObject:ctrl];
    }
    os_unfair_lock_unlock(&gActiveVirtualControllersLock);
}

static void id_register_standalone_virtual_display(IDVirtualDisplayWrapper *vd) {
    if (!vd) return;
    os_unfair_lock_lock(&gActiveVirtualControllersLock);
    if (!gActiveStandaloneVirtualDisplays) {
        gActiveStandaloneVirtualDisplays = [NSHashTable weakObjectsHashTable];
    }
    [gActiveStandaloneVirtualDisplays addObject:vd];
    os_unfair_lock_unlock(&gActiveVirtualControllersLock);
}

static void id_unregister_standalone_virtual_display(IDVirtualDisplayWrapper *vd) {
    if (!vd) return;
    os_unfair_lock_lock(&gActiveVirtualControllersLock);
    if (gActiveStandaloneVirtualDisplays) {
        [gActiveStandaloneVirtualDisplays removeObject:vd];
    }
    os_unfair_lock_unlock(&gActiveVirtualControllersLock);
}

static void id_schedule_reassert_standalone_vd(IDVirtualDisplayWrapper *vd, int64_t delayMs) {
    __weak IDVirtualDisplayWrapper *weakVd = vd;
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC),
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
        ^{
            @autoreleasepool {
                IDVirtualDisplayWrapper *strongVd = weakVd;
                if (!strongVd || !strongVd.displayObj || strongVd.displayID == kCGNullDirectDisplay) return;
                uint32_t wantW = strongVd.requestedLogicalW;
                uint32_t wantH = strongVd.requestedLogicalH;
                if (wantW < 320 || wantH < 240) return;
                CGRect curB = CGDisplayBounds(strongVd.displayID);
                uint32_t curW = (uint32_t)llround(curB.size.width);
                uint32_t curH = (uint32_t)llround(curB.size.height);
                if (!strongVd.lastModeMatchedExact || (curW > 0 && (curW != wantW || curH != wantH))) {
                    [strongVd selectMatchingCGDisplayModeLogicalW:wantW logicalH:wantH];
                }
            }
        }
    );
}

static void id_reassert_controller_vd_locked(IDCaptureController *strongCtrl) {
    if (id_ctrl_stopped_or_sleeping(strongCtrl) || !strongCtrl.virtualDisplay) {
        return;
    }
    uint32_t wantLogW = strongCtrl.requestedLogicalW;
    uint32_t wantLogH = strongCtrl.requestedLogicalH;
    if (wantLogW < 320 || wantLogH < 240) return;
    uint32_t scale = strongCtrl.hiDPI >= 2 ? 2 : 1;
    uint32_t wantPixW = (wantLogW * scale) & ~1u;
    uint32_t wantPixH = (wantLogH * scale) & ~1u;
    uint32_t curLogW = 0, curLogH = 0, curPixW = 0, curPixH = 0;
    [strongCtrl queryDisplayLogicalWidth:&curLogW logicalHeight:&curLogH pixelWidth:&curPixW pixelHeight:&curPixH];
    if (curLogW != wantLogW || curLogH != wantLogH || curPixW != wantPixW || curPixH != wantPixH) {
        id_diag_log(
            "vd_topology_reassert",
            @"displayID=%u cur=%ux%u(%ux%u) -> want=%ux%u(%ux%u)",
            strongCtrl.displayID, curLogW, curLogH, curPixW, curPixH,
            wantLogW, wantLogH, wantPixW, wantPixH
        );
        [strongCtrl.virtualDisplay selectMatchingCGDisplayModeLogicalW:wantLogW logicalH:wantLogH];
        if (!atomic_load_explicit(&strongCtrl->_paused, memory_order_acquire)) {
            [strongCtrl scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0];
        }
    }
}

static void id_schedule_reassert_controller_vd(IDCaptureController *ctrl, int64_t delayMs) {
    __weak IDCaptureController *weakCtrl = ctrl;
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC),
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
        ^{
            @autoreleasepool {
                IDCaptureController *strongCtrl = weakCtrl;
                if (id_ctrl_stopped_or_sleeping(strongCtrl)
                    || !strongCtrl.virtualDisplay
                    || !strongCtrl.lifecycleQueue) {
                    return;
                }
                dispatch_async(strongCtrl.lifecycleQueue, ^{
                    id_reassert_controller_vd_locked(strongCtrl);
                });
            }
        }
    );
}

static void id_reassert_active_virtual_displays_after_topology_change(void) {
    NSArray<IDCaptureController *> *snapshot = nil;
    NSArray<IDVirtualDisplayWrapper *> *standaloneSnap = nil;
    os_unfair_lock_lock(&gActiveVirtualControllersLock);
    if (gActiveVirtualControllers) {
        snapshot = [gActiveVirtualControllers allObjects];
    }
    if (gActiveStandaloneVirtualDisplays) {
        standaloneSnap = [gActiveStandaloneVirtualDisplays allObjects];
    }
    os_unfair_lock_unlock(&gActiveVirtualControllersLock);
    if ((!snapshot || snapshot.count == 0) && (!standaloneSnap || standaloneSnap.count == 0)) return;

    // Re-check twice (150ms & 550ms) because macOS WindowServer applies DisplaySets topology
    // profiles asynchronously after a standalone CGVirtualDisplay attaches or detaches.
    static const int64_t delaysMs[2] = { 150, 550 };
    for (int i = 0; i < 2; i++) {
        int64_t delayMs = delaysMs[i];
        for (IDVirtualDisplayWrapper *vd in standaloneSnap) {
            id_schedule_reassert_standalone_vd(vd, delayMs);
        }
        for (IDCaptureController *ctrl in snapshot) {
            id_schedule_reassert_controller_vd(ctrl, delayMs);
        }
    }
}

static void capture_power_callback(void *refCon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)service;
    IDCaptureController *ctrl = (__bridge IDCaptureController *)refCon;
    if (!ctrl) return;
    switch (messageType) {
        case kIOMessageCanSystemSleep:
            if (ctrl->_powerPort) {
                IOAllowPowerChange(ctrl->_powerPort, (long)messageArgument);
            }
            break;
        case kIOMessageSystemWillSleep:
            // Already dispatched on `ctrl.lifecycleQueue` via `IONotificationPortSetDispatchQueue` (Invariant CON-1).
            atomic_store_explicit(&ctrl->_sleeping, YES, memory_order_release);
            id_diag_log("power_sleep", @"displayID=%u", atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire));
            if (!atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) {
                [ctrl stopScreenCaptureKitLocked];
                if (ctrl.queue) {
                    dispatch_sync(ctrl.queue, ^{
                        [ctrl destroyEncoders];
                    });
                }
            }
            if (ctrl->_powerPort) {
                IOAllowPowerChange(ctrl->_powerPort, (long)messageArgument);
            }
            break;
        case kIOMessageSystemHasPoweredOn:
            atomic_store_explicit(&ctrl->_sleeping, NO, memory_order_release);
            id_diag_log("power_wake", @"displayID=%u", atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire));
            if (!atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)
                && !atomic_load_explicit(&ctrl->_paused, memory_order_acquire)) {
                [ctrl scheduleCaptureRestartAfterMs:600 targetW:0 targetH:0 attempt:0];
            }
            break;
        default:
            break;
    }
}

static void id_normalize_capture_dimensions(
    uint32_t window_id,
    int32_t *ioUseVirtual,
    uint32_t *ioWidth,
    uint32_t *ioHeight
) {
    uint32_t width = *ioWidth;
    uint32_t height = *ioHeight;
    if (window_id != 0) {
        *ioUseVirtual = 0;
        CGRect wb = CGRectZero;
        if (id_query_window_bounds(window_id, &wb)) {
            uint32_t bw = ((uint32_t)llround(wb.size.width)) & ~1u;
            uint32_t bh = ((uint32_t)llround(wb.size.height)) & ~1u;
            if (bw >= 64 && bh >= 64) {
                width = bw;
                height = bh;
            }
        }
        width = MAX(64u, width & ~1u);
        height = MAX(64u, height & ~1u);
    } else {
        width = (width & ~1u);
        height = (height & ~1u);
        if (width < 320) width = 1024;
        if (height < 240) height = 768;
    }
    *ioWidth = width;
    *ioHeight = height;
}

static IDCaptureController *id_alloc_capture_controller(
    int32_t use_virtual_display,
    uint32_t window_id,
    uint32_t width,
    uint32_t height,
    uint32_t hidpi,
    uint32_t max_pixel_edge,
    uint32_t fps,
    uint32_t bitrate_mbps,
    int32_t show_cursor,
    int32_t all_intra,
    uint32_t display_serial,
    const char *display_name,
    IDFrameCallback cb,
    void *ctx
) {
    IDCaptureController *ctrl = [IDCaptureController new];
    ctrl->_boundsLock = OS_UNFAIR_LOCK_INIT;
    ctrl->_scDisplayFrame = CGRectZero;
    atomic_store_explicit(&ctrl->_stopped, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_sleeping, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_paused, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_lowPower, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_forceNextKeyframe, YES, memory_order_release);
    atomic_store_explicit(&ctrl->_hasPendingEncode, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_loggedFirstPb, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_generation, 1, memory_order_release);
    atomic_store_explicit(&ctrl->_vtErrorStreak, 0, memory_order_release);
    atomic_store_explicit(&ctrl->_lastVtRebuildNs, 0, memory_order_release);
    atomic_store_explicit(&ctrl->_captureTier, 0, memory_order_release);
    atomic_store_explicit(&ctrl->_nullPbLogCount, 0, memory_order_release);
    atomic_store_explicit(&ctrl->_fallbackBusy, NO, memory_order_release);
    atomic_store_explicit(&ctrl->_windowResizePending, NO, memory_order_release);
    // Must start at 0 so `createEncoderWidth:height:` seeds the true encoded pixel dimensions (e.g. 2x HiDPI).
    atomic_store_explicit(&ctrl->_atomicSize, 0, memory_order_release);
    ctrl.useVirtualDisplay = (use_virtual_display != 0);
    ctrl.windowID = window_id;
    ctrl.lastWindowLogW = width;
    ctrl.lastWindowLogH = height;
    ctrl.requestedLogicalW = width;
    ctrl.requestedLogicalH = height;
    ctrl.displaySerial = display_serial;
    ctrl.displayName = display_name ? [NSString stringWithUTF8String:display_name] : @"idis";
    ctrl.hiDPI = hidpi >= 2 ? 2 : 1;
    ctrl.maxPixelEdge = max_pixel_edge >= 320 ? max_pixel_edge : 2048;
    ctrl.fps = fps > 0 ? fps : 30;
    ctrl.bitrateMbps = bitrate_mbps > 0 ? bitrate_mbps : 16;
    ctrl.showCursor = show_cursor != 0;
    atomic_store_explicit(&ctrl->_atomicShowCursor, show_cursor != 0, memory_order_release);
    ctrl.allIntra = all_intra != 0;
    ctrl.callback = cb;
    ctrl.callbackCtx = ctx;

    dispatch_queue_attr_t qAttr = dispatch_queue_attr_make_with_autorelease_frequency(
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0),
        DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM
    );
    ctrl.queue = dispatch_queue_create("idis.mac.capture", qAttr);

    dispatch_queue_attr_t lcAttr = dispatch_queue_attr_make_with_autorelease_frequency(
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0),
        DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM
    );
    ctrl.lifecycleQueue = dispatch_queue_create("idis.mac.lifecycle", lcAttr);
    return ctrl;
}

static BOOL id_setup_capture_virtual_display(
    IDCaptureController *ctrl,
    uint32_t width,
    uint32_t height,
    uint32_t display_serial
) {
    NSString *name = ctrl.displayName;
    __weak IDCaptureController *weakCtrl = ctrl;
    IDVirtualDisplayWrapper *vd = [[IDVirtualDisplayWrapper alloc]
        initWithWidth:width
               height:height
                hiDPI:ctrl.hiDPI
            productID:0x5B11u
            serialNum:display_serial
                 name:name
   terminationHandler:^(id display, NSError * _Nullable error) {
        id_diag_log("vd_terminated", @"err=%@", error ? error.localizedDescription : @"none");
        IDCaptureController *strongCtrl = weakCtrl;
        if (!strongCtrl
            || atomic_load_explicit(&strongCtrl->_stopped, memory_order_acquire)
            || atomic_load_explicit(&strongCtrl->_sleeping, memory_order_acquire)
            || atomic_load_explicit(&strongCtrl->_paused, memory_order_acquire)) {
            return;
        }
        dispatch_async(strongCtrl.queue, ^{
            if (atomic_load_explicit(&strongCtrl->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongCtrl->_sleeping, memory_order_acquire)
                || atomic_load_explicit(&strongCtrl->_paused, memory_order_acquire)) {
                return;
            }
            if (!strongCtrl.virtualDisplay || (display && strongCtrl.virtualDisplay.displayObj != display)) {
                return;
            }
            [strongCtrl scheduleCaptureRestartAfterMs:600 targetW:0 targetH:0 attempt:2];
        });
    }];
    if (!vd || vd.displayID == kCGNullDirectDisplay) {
        // Never silently fall back to CGMainDisplayID() when a virtual display was requested:
        // that would leak the primary Mac desktop to Web/iPad viewers instead of failing cleanly.
        id_diag_log("vd_create_failed", @"name=%@ req=%ux%u hidpi=%u", name, width, height, ctrl.hiDPI);
        return NO;
    }
    ctrl.virtualDisplay = vd;
    ctrl.displayID = vd.displayID;
    atomic_store_explicit(&ctrl->_atomicDisplayID, (uint32_t)vd.displayID, memory_order_release);
    // Wait up to 800ms for WindowServer to leave the initial 1x1 placeholder mode
    // (especially on Intel x86_64 macOS) and commit the requested virtual display mode.
    (void)id_ctrl_wait_vd_mode(ctrl, vd, width, height, 20, (1u << 1) | (1u << 7), 0, NO);
    return YES;
}

static void id_release_capture_sleep_assertions(IDCaptureController *ctrl) {
    if (!ctrl) return;
    if (ctrl.sleepAssertionID != 0) {
        IOPMAssertionRelease(ctrl.sleepAssertionID);
        ctrl.sleepAssertionID = 0;
    }
    if (ctrl.systemSleepAssertionID != 0) {
        IOPMAssertionRelease(ctrl.systemSleepAssertionID);
        ctrl.systemSleepAssertionID = 0;
    }
}

static void id_acquire_capture_sleep_assertion(IDCaptureController *ctrl) {
    if (!ctrl || atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
    // Hold PreventUserIdleSystemSleep for every active streaming capture even when
    // allow_display_sleep lets the panel sleep; released on pause/stop when 0 sessions remain.
    if (ctrl.systemSleepAssertionID == 0) {
        IOPMAssertionID sysID = 0;
        if (IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleSystemSleep,
                kIOPMAssertionLevelOn,
                CFSTR("idis active streaming session"),
                &sysID) == kIOReturnSuccess) {
            ctrl.systemSleepAssertionID = sysID;
        }
    }
    BOOL allowDisplaySleep = (atomic_load_explicit(&ctrl->_lowPowerFlags, memory_order_acquire) & 2u) != 0;
    if (allowDisplaySleep) {
        if (ctrl.sleepAssertionID != 0) {
            IOPMAssertionRelease(ctrl.sleepAssertionID);
            ctrl.sleepAssertionID = 0;
        }
    } else if (ctrl.sleepAssertionID == 0) {
        IOPMAssertionID assertionID = 0;
        if (IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleDisplaySleep,
                kIOPMAssertionLevelOn,
                CFSTR("idis active extended display session"),
                &assertionID) == kIOReturnSuccess) {
            ctrl.sleepAssertionID = assertionID;
        }
    }
}

static void *id_macos_capture_start_internal(
    int32_t use_virtual_display,
    uint32_t display_id,
    uint32_t window_id,
    uint32_t width,
    uint32_t height,
    uint32_t hidpi,
    uint32_t max_pixel_edge,
    uint32_t fps,
    uint32_t bitrate_mbps,
    int32_t show_cursor,
    int32_t all_intra,
    uint32_t display_serial,
    const char *display_name,
    IDFrameCallback cb,
    void *ctx
) {
    @autoreleasepool {
        id_normalize_capture_dimensions(window_id, &use_virtual_display, &width, &height);

        IDCaptureController *ctrl = id_alloc_capture_controller(
            use_virtual_display,
            window_id,
            width,
            height,
            hidpi,
            max_pixel_edge,
            fps,
            bitrate_mbps,
            show_cursor,
            all_intra,
            display_serial,
            display_name,
            cb,
            ctx
        );

        if (use_virtual_display) {
            if (!id_setup_capture_virtual_display(ctrl, width, height, display_serial)) {
                [ctrl stop];
                return NULL;
            }
        } else {
            ctrl.displayID = display_id != 0 ? display_id : CGMainDisplayID();
            atomic_store_explicit(&ctrl->_atomicDisplayID, (uint32_t)ctrl.displayID, memory_order_release);
        }

        uint32_t pixW = width, pixH = height;
        [ctrl computeCapturePixelWidth:&pixW height:&pixH logicalWidth:width logicalHeight:height];

        if (![ctrl createEncoderWidth:pixW height:pixH]) {
            [ctrl stop];
            return NULL;
        }

        [ctrl installLifecycleObservers];

        __block BOOL started = NO;
        dispatch_sync(ctrl.lifecycleQueue, ^{
            started = [ctrl startScreenCaptureKitLockedWithWidth:pixW height:pixH];
        });
        if (!started) {
            [ctrl stop];
            return NULL;
        }
        if (ctrl.virtualDisplay) {
            id_register_active_virtual_controller(ctrl);
        }

        id_acquire_capture_sleep_assertion(ctrl);
        return (__bridge_retained void *)ctrl;
    }
}

void *id_macos_capture_start(
    int32_t use_virtual_display,
    uint32_t display_id,
    uint32_t width,
    uint32_t height,
    uint32_t hidpi,
    uint32_t max_pixel_edge,
    uint32_t fps,
    uint32_t bitrate_mbps,
    int32_t show_cursor,
    int32_t all_intra,
    uint32_t display_serial,
    const char *display_name,
    IDFrameCallback cb,
    void *ctx
) {
    return id_macos_capture_start_internal(
        use_virtual_display,
        display_id,
        0,
        width,
        height,
        hidpi,
        max_pixel_edge,
        fps,
        bitrate_mbps,
        show_cursor,
        all_intra,
        display_serial,
        display_name,
        cb,
        ctx
    );
}

void *id_macos_capture_start_window(
    uint32_t window_id,
    uint32_t width,
    uint32_t height,
    uint32_t hidpi,
    uint32_t max_pixel_edge,
    uint32_t fps,
    uint32_t bitrate_mbps,
    int32_t show_cursor,
    int32_t all_intra,
    const char *window_name,
    IDFrameCallback cb,
    void *ctx
) {
    if (window_id == 0) return NULL;
    return id_macos_capture_start_internal(
        0,
        0,
        window_id,
        width,
        height,
        hidpi,
        max_pixel_edge,
        fps,
        bitrate_mbps,
        show_cursor,
        all_intra,
        0,
        window_name,
        cb,
        ctx
    );
}

