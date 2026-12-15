#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <IOSurface/IOSurface.h>
#import <VideoToolbox/VideoToolbox.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Carbon/Carbon.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <malloc/malloc.h>
#include <notify.h>
#include <os/lock.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>

extern char **environ;

typedef void (*IDDiagCallback)(const char *event, const char *detail);
static _Atomic(IDDiagCallback) gDiagCallback = NULL;
static _Atomic BOOL gLastScreenCaptureDenied = NO;

void id_macos_set_diag_callback(IDDiagCallback cb) {
    atomic_store_explicit(&gDiagCallback, cb, memory_order_release);
}

static void id_diag_log(const char *event, NSString *fmt, ...) NS_FORMAT_FUNCTION(2, 3);
static void id_diag_log(const char *event, NSString *fmt, ...) {
    IDDiagCallback cb = atomic_load_explicit(&gDiagCallback, memory_order_acquire);
    if (!cb || !event || !fmt) return;
    @autoreleasepool {
        va_list args;
        va_start(args, fmt);
        NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
        va_end(args);
        cb(event, msg.UTF8String ?: "");
    }
}

typedef void (*IDFrameCallback)(
    void *ctx,
    uint32_t width,
    uint32_t height,
    uint32_t bytes_per_row,
    int32_t is_keyframe,
    const uint8_t *data,
    size_t len
);

typedef struct {
    char user_name[128];
    char host_name[256];
    char os_version[256];
    uint64_t physical_memory;
    uint64_t cpu_count;
} IDHostInfo;

void id_macos_get_host_info(IDHostInfo *out) {
    @autoreleasepool {
        if (!out) return;
        memset(out, 0, sizeof(*out));
        NSProcessInfo *pi = [NSProcessInfo processInfo];
        NSString *user = pi.environment[@"USER"] ?: NSUserName() ?: @"user";
        NSString *host = [[NSHost currentHost] localizedName] ?: pi.hostName ?: @"Mac";
        NSString *ver = pi.operatingSystemVersionString ?: @"macOS";
        strlcpy(out->user_name, user.UTF8String, sizeof(out->user_name));
        strlcpy(out->host_name, host.UTF8String, sizeof(out->host_name));
        strlcpy(out->os_version, ver.UTF8String, sizeof(out->os_version));
        out->physical_memory = (uint64_t)pi.physicalMemory;
        out->cpu_count = (uint64_t)pi.processorCount;
    }
}

// ============================================================================
// Private CGVirtualDisplay method signatures (compile-time declarations only;
// classes are resolved dynamically via NSClassFromString so ARC manages
// +1 init returns safely without raw objc_msgSend UB).
// ============================================================================

@protocol IDCGVirtualDisplayModeProto <NSObject>
- (nullable instancetype)initWithWidth:(NSUInteger)width height:(NSUInteger)height refreshRate:(double)refreshRate;
@end

@protocol IDCGVirtualDisplayProto <NSObject>
- (nullable instancetype)initWithDescriptor:(id)descriptor;
- (BOOL)applySettings:(id)settings;
@end

// ============================================================================
// Bonjour publisher (_MSM_Video_Control_Service._tcp. & _MSM_Video_Service._tcp.)
// Uses IOKit IORegisterForSystemPower so wake republish works in headless CLI!
// ============================================================================

#include <time.h>

@interface IDBonjourRunner : NSObject <NSNetServiceDelegate> {
@public
    _Atomic BOOL _stopped;
    _Atomic uint64_t _republishAfterNs;
    os_unfair_lock _rlLock;
    CFRunLoopRef _runLoop;
    io_connect_t _powerPort;
    IONotificationPortRef _powerNotifyPort;
    io_object_t _powerNotifier;
}
@property (nonatomic, copy) NSString *serviceName;
@property (nonatomic, assign) uint16_t telemetryPort;
@property (nonatomic, assign) uint16_t dataPort;
@property (nonatomic, strong) NSNetService *telemetryService;
@property (nonatomic, strong) NSNetService *dataService;
@property (nonatomic, strong) NSThread *runThread;
@property (nonatomic, strong) dispatch_queue_t powerQueue;
- (void)wakeRunLoop;
@end

static uint64_t id_monotonic_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void bonjour_power_callback(void *refCon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)service;
    IDBonjourRunner *runner = (__bridge IDBonjourRunner *)refCon;
    if (!runner) return;
    switch (messageType) {
        case kIOMessageCanSystemSleep:
        case kIOMessageSystemWillSleep:
            if (runner->_powerPort) {
                IOAllowPowerChange(runner->_powerPort, (long)messageArgument);
            }
            break;
        case kIOMessageSystemHasPoweredOn:
            if (!atomic_load_explicit(&runner->_stopped, memory_order_acquire)) {
                // Delay 2.0s after wake so Wi-Fi/DHCP associates before republishing fresh NSNetService instances.
                uint64_t target = id_monotonic_ns() + (uint64_t)(2000ULL * NSEC_PER_MSEC);
                atomic_store_explicit(&runner->_republishAfterNs, target, memory_order_release);
                [runner wakeRunLoop];
            }
            break;
        default:
            break;
    }
}

@implementation IDBonjourRunner
- (instancetype)init {
    self = [super init];
    if (self) {
        _rlLock = OS_UNFAIR_LOCK_INIT;
        _runLoop = NULL;
    }
    return self;
}

- (void)wakeRunLoop {
    os_unfair_lock_lock(&_rlLock);
    CFRunLoopRef rl = _runLoop;
    if (rl) {
        CFRunLoopStop(rl);
    }
    os_unfair_lock_unlock(&_rlLock);
}

- (void)startWithName:(NSString *)name telemetryPort:(uint16_t)tPort dataPort:(uint16_t)dPort {
    atomic_store_explicit(&_stopped, NO, memory_order_release);
    atomic_store_explicit(&_republishAfterNs, 0, memory_order_release);
    self.serviceName = name ?: @"Mac";
    self.telemetryPort = tPort;
    self.dataPort = dPort;

    self.powerQueue = dispatch_queue_create("idis.mac.bonjour.power", DISPATCH_QUEUE_SERIAL);
    _powerPort = IORegisterForSystemPower((__bridge void *)self, &_powerNotifyPort, bonjour_power_callback, &_powerNotifier);
    if (_powerPort && _powerNotifyPort) {
        IONotificationPortSetDispatchQueue(_powerNotifyPort, self.powerQueue);
    }

    self.runThread = [[NSThread alloc] initWithTarget:self selector:@selector(threadMain) object:nil];
    self.runThread.name = @"idis-bonjour";
    [self.runThread start];
}

- (void)publishFreshOnRunLoop:(NSRunLoop *)rl {
    if (self.telemetryService) {
        self.telemetryService.delegate = nil;
        [self.telemetryService stop];
        [self.telemetryService removeFromRunLoop:rl forMode:NSDefaultRunLoopMode];
        self.telemetryService = nil;
    }
    if (self.dataService) {
        self.dataService.delegate = nil;
        [self.dataService stop];
        [self.dataService removeFromRunLoop:rl forMode:NSDefaultRunLoopMode];
        self.dataService = nil;
    }
    self.telemetryService = [[NSNetService alloc] initWithDomain:@"local."
                                                            type:@"_MSM_Video_Control_Service._tcp."
                                                            name:self.serviceName
                                                            port:(int)self.telemetryPort];
    self.dataService = [[NSNetService alloc] initWithDomain:@"local."
                                                       type:@"_MSM_Video_Service._tcp."
                                                       name:self.serviceName
                                                       port:(int)self.dataPort];
    self.telemetryService.delegate = self;
    self.dataService.delegate = self;
    [self.telemetryService scheduleInRunLoop:rl forMode:NSDefaultRunLoopMode];
    [self.dataService scheduleInRunLoop:rl forMode:NSDefaultRunLoopMode];
    [self.telemetryService publish];
    [self.dataService publish];
}

- (void)netServiceDidPublish:(NSNetService *)sender {
    id_diag_log("bonjour_published", @"type=%@ port=%ld", sender.type, (long)sender.port);
}

- (void)netService:(NSNetService *)sender didNotPublish:(NSDictionary<NSString *, NSNumber *> *)errorDict {
    id_diag_log("bonjour_publish_err", @"type=%@ err=%@", sender.type, errorDict);
    if (!atomic_load_explicit(&_stopped, memory_order_acquire)) {
        uint64_t retryAt = id_monotonic_ns() + (uint64_t)(3000ULL * NSEC_PER_MSEC);
        atomic_store_explicit(&_republishAfterNs, retryAt, memory_order_release);
        [self wakeRunLoop];
    }
}

- (void)netServiceDidStop:(NSNetService *)sender {
    (void)sender;
}

- (void)threadMain {
    @autoreleasepool {
        NSRunLoop *rl = [NSRunLoop currentRunLoop];
        os_unfair_lock_lock(&_rlLock);
        _runLoop = CFRunLoopGetCurrent();
        os_unfair_lock_unlock(&_rlLock);

        [self publishFreshOnRunLoop:rl];
        while (!atomic_load_explicit(&_stopped, memory_order_acquire)) {
            @autoreleasepool {
                double waitSecs = 60.0;
                uint64_t due = atomic_load_explicit(&_republishAfterNs, memory_order_acquire);
                if (due != 0) {
                    uint64_t nowNs = id_monotonic_ns();
                    if (nowNs >= due) {
                        waitSecs = 0.0;
                    } else {
                        double rem = (double)(due - nowNs) / (double)NSEC_PER_SEC;
                        if (rem < waitSecs) waitSecs = rem;
                        if (waitSecs < 0.05) waitSecs = 0.05;
                    }
                }
                if (waitSecs > 0.0) {
                    BOOL ran = [rl runMode:NSDefaultRunLoopMode
                                beforeDate:[NSDate dateWithTimeIntervalSinceNow:waitSecs]];
                    if (!ran && !atomic_load_explicit(&_stopped, memory_order_acquire)) {
                        usleep(100000);
                    }
                }
                due = atomic_load_explicit(&_republishAfterNs, memory_order_acquire);
                if (due != 0 && id_monotonic_ns() >= due) {
                    if (atomic_compare_exchange_strong_explicit(
                            &_republishAfterNs, &due, 0, memory_order_acq_rel, memory_order_acquire)
                        && !atomic_load_explicit(&_stopped, memory_order_acquire)) {
                        id_diag_log("bonjour_republish", @"name=%@", self.serviceName);
                        [self publishFreshOnRunLoop:rl];
                    }
                }
            }
        }
        os_unfair_lock_lock(&_rlLock);
        _runLoop = NULL;
        os_unfair_lock_unlock(&_rlLock);

        if (self.telemetryService) {
            self.telemetryService.delegate = nil;
            [self.telemetryService stop];
        }
        if (self.dataService) {
            self.dataService.delegate = nil;
            [self.dataService stop];
        }
        [rl runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    }
}

- (void)stop {
    atomic_store_explicit(&_stopped, YES, memory_order_release);
    [self wakeRunLoop];
    if (_powerNotifier) {
        IODeregisterForSystemPower(&_powerNotifier);
        _powerNotifier = 0;
    }
    if (_powerNotifyPort) {
        IONotificationPortDestroy(_powerNotifyPort);
        _powerNotifyPort = NULL;
    }
    // Drain powerQueue BEFORE closing _powerPort so any in-flight callback sees a valid port.
    if (self.powerQueue) {
        dispatch_sync(self.powerQueue, ^{});
    }
    if (_powerPort) {
        IOServiceClose(_powerPort);
        _powerPort = 0;
    }
}
@end

void *id_macos_bonjour_start(const char *service_name, uint16_t telemetry_port, uint16_t data_port) {
    @autoreleasepool {
        IDBonjourRunner *runner = [IDBonjourRunner new];
        NSString *name = service_name ? [NSString stringWithUTF8String:service_name] : @"Mac";
        [runner startWithName:name telemetryPort:telemetry_port dataPort:data_port];
        return (__bridge_retained void *)runner;
    }
}

void id_macos_bonjour_stop(void *handle) {
    @autoreleasepool {
        if (!handle) return;
        IDBonjourRunner *runner = (__bridge_transfer IDBonjourRunner *)handle;
        [runner stop];
    }
}

// ============================================================================
// Subprocess display-mode helper (bypasses macOS CoreGraphics creator-process
// cache bug where CGDisplayCopyAllDisplayModes returns NULL for virtual displays
// created in a process that already initialized CoreGraphics).
// ============================================================================

static CFArrayRef id_helper_copy_display_modes_with_retry(CGDirectDisplayID displayID) {
    NSDictionary *opts = @{ (__bridge NSString *)kCGDisplayShowDuplicateLowResolutionModes: @YES };
    for (int attempt = 0; attempt < 8; attempt++) {
        CFArrayRef modes = CGDisplayCopyAllDisplayModes(displayID, (__bridge CFDictionaryRef)opts);
        if (modes && CFArrayGetCount(modes) > 0) {
            return modes;
        }
        if (modes) {
            CFRelease(modes);
        }
        usleep(40000);
    }
    return NULL;
}

static CGDisplayModeRef id_helper_select_display_mode(
    CFArrayRef modes,
    uint32_t logicalW,
    uint32_t logicalH,
    uint32_t pixelW,
    uint32_t pixelH,
    const char **outKind,
    BOOL *outIsExact
) {
    CGDisplayModeRef pixelHiDPIMatch = NULL;
    CGDisplayModeRef logicalMatch = NULL;
    CFIndex count = CFArrayGetCount(modes);
    for (CFIndex i = 0; i < count; i++) {
        CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
        size_t lw = CGDisplayModeGetWidth(m);
        size_t lh = CGDisplayModeGetHeight(m);
        size_t pw = CGDisplayModeGetPixelWidth(m);
        size_t ph = CGDisplayModeGetPixelHeight(m);
        BOOL logicalEq = (lw == logicalW && lh == logicalH);
        BOOL pixelEq = (pw == pixelW && ph == pixelH);
        if (logicalEq && pixelEq) {
            *outKind = "exact";
            *outIsExact = YES;
            return m;
        }
        if (!pixelHiDPIMatch && pixelEq && pixelW > logicalW && lw < pw) {
            pixelHiDPIMatch = m;
        }
        if (!logicalMatch && logicalEq) {
            logicalMatch = m;
        }
    }
    *outIsExact = NO;
    if (pixelHiDPIMatch) {
        *outKind = "hidpi_pix";
        return pixelHiDPIMatch;
    }
    if (logicalMatch) {
        *outKind = "logical";
        return logicalMatch;
    }
    *outKind = "miss";
    return NULL;
}

static void id_helper_print_available_modes(CFArrayRef modes) {
    CFIndex count = CFArrayGetCount(modes);
    NSMutableString *avail = [NSMutableString string];
    for (CFIndex i = 0; i < count && i < 16; i++) {
        CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
        [avail appendFormat:@"%zux%zu(%zux%zu) ",
            CGDisplayModeGetWidth(m),
            CGDisplayModeGetHeight(m),
            CGDisplayModeGetPixelWidth(m),
            CGDisplayModeGetPixelHeight(m)];
    }
    printf("miss count=%ld avail=[%s]\n", (long)count, avail.UTF8String ?: "");
}

int32_t id_macos_helper_set_display_mode(
    uint32_t display_id,
    uint32_t logical_w,
    uint32_t logical_h,
    uint32_t pixel_w,
    uint32_t pixel_h
) {
    @autoreleasepool {
        if (display_id == kCGNullDirectDisplay || logical_w < 320 || logical_h < 240) {
            printf("invalid_args\n");
            fflush(stdout);
            return 1;
        }
        CFArrayRef modes = id_helper_copy_display_modes_with_retry((CGDirectDisplayID)display_id);
        if (!modes) {
            printf("modes_null\n");
            fflush(stdout);
            return 1;
        }

        CFIndex count = CFArrayGetCount(modes);
        const char *kind = "logical";
        BOOL isExact = NO;
        CGDisplayModeRef chosen = id_helper_select_display_mode(
            modes, logical_w, logical_h, pixel_w, pixel_h, &kind, &isExact
        );
        int32_t rc = 1;
        if (chosen) {
            CGError err = CGDisplaySetDisplayMode((CGDirectDisplayID)display_id, chosen, NULL);
            printf(
                "%s chosen=%zux%zu(%zux%zu) err=%d count=%ld\n",
                kind,
                CGDisplayModeGetWidth(chosen),
                CGDisplayModeGetHeight(chosen),
                CGDisplayModeGetPixelWidth(chosen),
                CGDisplayModeGetPixelHeight(chosen),
                (int)err,
                (long)count
            );
            if (err == kCGErrorSuccess) {
                rc = isExact ? 0 : 2;
            }
        } else {
            id_helper_print_available_modes(modes);
        }
        fflush(stdout);
        CFRelease(modes);
        return rc;
    }
}

static BOOL id_spawn_set_display_mode_helper(
    CGDirectDisplayID displayID,
    uint32_t logicalW,
    uint32_t logicalH,
    uint32_t wantPixW,
    uint32_t wantPixH
) {
    char rawPath[4096];
    uint32_t pathSize = sizeof(rawPath);
    if (_NSGetExecutablePath(rawPath, &pathSize) != 0) {
        return NO;
    }
    char resolvedPath[PATH_MAX];
    const char *exePath = realpath(rawPath, resolvedPath) ? resolvedPath : rawPath;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return NO;
    }
    fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    char idBuf[32], lwBuf[32], lhBuf[32], pwBuf[32], phBuf[32];
    snprintf(idBuf, sizeof(idBuf), "%u", (unsigned)displayID);
    snprintf(lwBuf, sizeof(lwBuf), "%u", logicalW);
    snprintf(lhBuf, sizeof(lhBuf), "%u", logicalH);
    snprintf(pwBuf, sizeof(pwBuf), "%u", wantPixW);
    snprintf(phBuf, sizeof(phBuf), "%u", wantPixH);

    char *argv[] = {
        (char *)exePath,
        (char *)"--internal-macos-set-display-mode",
        idBuf,
        lwBuf,
        lhBuf,
        pwBuf,
        phBuf,
        NULL
    };

    pid_t pid = -1;
    int spawnRc = posix_spawn(&pid, exePath, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (spawnRc != 0 || pid <= 0) {
        close(pipefd[0]);
        id_diag_log("vd_set_mode_helper_err", @"spawnRc=%d", spawnRc);
        return NO;
    }

    char outBuf[512];
    size_t outLen = 0;
    int status = 0;
    BOOL exited = NO;
    for (int i = 0; i < 125; i++) {
        struct pollfd pfd = { .fd = pipefd[0], .events = POLLIN };
        if (poll(&pfd, 1, 20) > 0 && outLen + 1 < sizeof(outBuf)) {
            ssize_t n = read(pipefd[0], outBuf + outLen, sizeof(outBuf) - 1 - outLen);
            if (n > 0) outLen += (size_t)n;
        }
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            exited = YES;
            break;
        }
    }
    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    while (outLen + 1 < sizeof(outBuf)) {
        ssize_t n = read(pipefd[0], outBuf + outLen, sizeof(outBuf) - 1 - outLen);
        if (n <= 0) break;
        outLen += (size_t)n;
    }
    close(pipefd[0]);
    while (outLen > 0 && (outBuf[outLen - 1] == '\n' || outBuf[outLen - 1] == '\r')) {
        outLen--;
    }
    outBuf[outLen] = '\0';

    int exitCode = (exited && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    id_diag_log(
        "vd_set_mode_helper",
        @"displayID=%u req=%ux%u wantPix=%ux%u rc=%d out=%s",
        (unsigned)displayID,
        logicalW,
        logicalH,
        wantPixW,
        wantPixH,
        exitCode,
        outBuf[0] ? outBuf : "<empty>"
    );
    return (exitCode == 0);
}

// ============================================================================
// Runtime CGVirtualDisplay wrapper
// ============================================================================

@interface IDVirtualDisplayWrapper : NSObject
@property (nonatomic, strong) id displayObj;
@property (nonatomic, assign) CGDirectDisplayID displayID;
@property (nonatomic, assign) uint32_t hiDPI;
@property (nonatomic, assign) BOOL lastModeMatchedExact;
@property (nonatomic, assign) uint32_t requestedLogicalW;
@property (nonatomic, assign) uint32_t requestedLogicalH;
@end

@implementation IDVirtualDisplayWrapper

+ (BOOL)isAvailable {
    return NSClassFromString(@"CGVirtualDisplay") != nil &&
           NSClassFromString(@"CGVirtualDisplayDescriptor") != nil &&
           NSClassFromString(@"CGVirtualDisplaySettings") != nil &&
           NSClassFromString(@"CGVirtualDisplayMode") != nil;
}

static _Atomic uint64_t gLastVirtualDisplayTopologyChangeNs = 0;

static void id_mark_virtual_display_topology_change(void) {
    atomic_store_explicit(&gLastVirtualDisplayTopologyChangeNs, id_monotonic_ns(), memory_order_release);
}

static BOOL id_in_virtual_display_topology_guard_window(void) {
    uint64_t ts = atomic_load_explicit(&gLastVirtualDisplayTopologyChangeNs, memory_order_acquire);
    if (ts == 0) return NO;
    uint64_t now = id_monotonic_ns();
    return now >= ts && (now - ts) < 3500000000ULL;
}

- (nullable instancetype)initWithWidth:(uint32_t)width
                                height:(uint32_t)height
                                 hiDPI:(uint32_t)hiDPI
                             productID:(uint32_t)productID
                             serialNum:(uint32_t)serialNum
                                  name:(NSString *)name
                    terminationHandler:(nullable void (^)(id display, NSError * _Nullable error))termHandler {
    self = [super init];
    if (!self) return nil;
    if (![IDVirtualDisplayWrapper isAvailable]) return nil;

    id_mark_virtual_display_topology_change();
    self.hiDPI = hiDPI >= 2 ? 2 : 1;
    self.requestedLogicalW = width;
    self.requestedLogicalH = height;
    // Keep maxPixels, sizeInMillimeters, vendorID, productID, and serialNum deterministic across
    // reconnects so macOS WindowServer recognizes the same monitor and preserves arrangement & windows.
    // 7680x4320 supports up to 4K 2x HiDPI modes without WindowServer clamping away requested modes.
    uint32_t maxW = 7680;
    uint32_t maxH = 4320;
    uint32_t stableSerial = serialNum != 0 ? serialNum : 0x49440001u;
    uint32_t stableProductID = productID != 0 ? productID : 0x5B11u;

    Class descCls = NSClassFromString(@"CGVirtualDisplayDescriptor");
    id desc = [descCls new];
    [desc setValue:(name ?: @"idis") forKey:@"name"];
    [desc setValue:@(maxW) forKey:@"maxPixelsWide"];
    [desc setValue:@(maxH) forKey:@"maxPixelsHigh"];
    // Match physical panel aspect ratio (~132 pt/inch / ~264 PPI iPad Retina) and scale both axes
    // proportionally when clamping to [80mm, 600mm] so small displays like 480x320 keep 1.5:1 aspect.
    double mmW = (double)width * 25.4 / 132.0;
    double mmH = (double)height * 25.4 / 132.0;
    double minSide = MIN(mmW, mmH);
    if (minSide > 0.0 && minSide < 80.0) {
        double k = 80.0 / minSide;
        mmW *= k;
        mmH *= k;
    }
    double maxSide = MAX(mmW, mmH);
    if (maxSide > 600.0) {
        double k = 600.0 / maxSide;
        mmW *= k;
        mmH *= k;
    }
    mmW = MAX(80.0, MIN(600.0, mmW));
    mmH = MAX(80.0, MIN(600.0, mmH));
    CGSize sizeMM = CGSizeMake(mmW, mmH);
    [desc setValue:[NSValue valueWithSize:sizeMM] forKey:@"sizeInMillimeters"];
    [desc setValue:@(0x1E6D) forKey:@"vendorID"];
    [desc setValue:@(stableProductID) forKey:@"productID"];
    [desc setValue:@(stableSerial) forKey:@"serialNum"];
    if ([desc respondsToSelector:NSSelectorFromString(@"setWhitePoint:")]) {
        [desc setValue:[NSValue valueWithPoint:NSMakePoint(0.3127, 0.3290)] forKey:@"whitePoint"];
    }
    if ([desc respondsToSelector:NSSelectorFromString(@"setRedPrimary:")]) {
        [desc setValue:[NSValue valueWithPoint:NSMakePoint(0.6400, 0.3300)] forKey:@"redPrimary"];
    }
    if ([desc respondsToSelector:NSSelectorFromString(@"setGreenPrimary:")]) {
        [desc setValue:[NSValue valueWithPoint:NSMakePoint(0.3000, 0.6000)] forKey:@"greenPrimary"];
    }
    if ([desc respondsToSelector:NSSelectorFromString(@"setBluePrimary:")]) {
        [desc setValue:[NSValue valueWithPoint:NSMakePoint(0.1500, 0.0600)] forKey:@"bluePrimary"];
    }
    static dispatch_queue_t gVdQueue = nil;
    static dispatch_once_t vdQueueOnce;
    dispatch_once(&vdQueueOnce, ^{
        gVdQueue = dispatch_queue_create("com.mrlyc.idis.vd", DISPATCH_QUEUE_SERIAL);
    });
    [desc setValue:gVdQueue forKey:@"queue"];
    if (termHandler && [desc respondsToSelector:NSSelectorFromString(@"setTerminationHandler:")]) {
        [desc setValue:termHandler forKey:@"terminationHandler"];
    }

    Class dispCls = NSClassFromString(@"CGVirtualDisplay");
    if (![dispCls instancesRespondToSelector:@selector(initWithDescriptor:)]) return nil;
    id allocDisp = [dispCls alloc];
    id disp = [(id<IDCGVirtualDisplayProto>)allocDisp initWithDescriptor:desc];
    if (!disp) return nil;
    self.displayObj = disp;
    NSNumber *didNum = [disp valueForKey:@"displayID"];
    self.displayID = didNum ? didNum.unsignedIntValue : kCGNullDirectDisplay;

    if (![self applyWidth:width height:height]) {
        self.displayObj = nil;
        self.displayID = kCGNullDirectDisplay;
        return nil;
    }

    if (self.displayID == kCGNullDirectDisplay) {
        didNum = [disp valueForKey:@"displayID"];
        self.displayID = didNum ? didNum.unsignedIntValue : kCGNullDirectDisplay;
    }
    if (self.displayID == kCGNullDirectDisplay) {
        self.displayObj = nil;
        return nil;
    }
    // Ensure macOS WindowServer attaches the virtual display as an independent extended display
    // rather than mirroring the primary screen (mirrored displays hide macOS Displays Arrangement).
    if (CGDisplayMirrorsDisplay(self.displayID) != kCGNullDirectDisplay) {
        CGDisplayConfigRef cfg = NULL;
        if (CGBeginDisplayConfiguration(&cfg) == kCGErrorSuccess && cfg) {
            CGConfigureDisplayMirrorOfDisplay(cfg, self.displayID, kCGNullDirectDisplay);
            CGCompleteDisplayConfiguration(cfg, kCGConfigureForSession);
        }
    }
    return self;
}

- (BOOL)selectMatchingCGDisplayModeLogicalW:(uint32_t)logicalW logicalH:(uint32_t)logicalH {
    if (self.displayID == kCGNullDirectDisplay) return NO;
    uint32_t wantPixW = logicalW * (self.hiDPI >= 2 ? 2 : 1);
    uint32_t wantPixH = logicalH * (self.hiDPI >= 2 ? 2 : 1);
    NSDictionary *opts = @{ (__bridge NSString *)kCGDisplayShowDuplicateLowResolutionModes: @YES };
    CFArrayRef modes = CGDisplayCopyAllDisplayModes(self.displayID, (__bridge CFDictionaryRef)opts);
    if (!modes || CFArrayGetCount(modes) == 0) {
        if (modes) CFRelease(modes);
        // CoreGraphics returns NULL for virtual displays created after CG init in the same process;
        // invoke our lightweight child helper which sees the full WindowServer mode table cleanly.
        return id_spawn_set_display_mode_helper(self.displayID, logicalW, logicalH, wantPixW, wantPixH);
    }

    CGDisplayModeRef exactMatch = NULL;
    CGDisplayModeRef pixelHiDPIMatch = NULL;
    CGDisplayModeRef logicalMatch = NULL;
    CFIndex count = CFArrayGetCount(modes);
    for (CFIndex i = 0; i < count; i++) {
        CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
        size_t lw = CGDisplayModeGetWidth(m);
        size_t lh = CGDisplayModeGetHeight(m);
        size_t pw = CGDisplayModeGetPixelWidth(m);
        size_t ph = CGDisplayModeGetPixelHeight(m);
        if (lw == logicalW && lh == logicalH && pw == wantPixW && ph == wantPixH) {
            exactMatch = m;
            break;
        }
        if (!pixelHiDPIMatch && wantPixW > logicalW && pw == wantPixW && ph == wantPixH && lw < pw) {
            pixelHiDPIMatch = m;
        }
        if (!logicalMatch && lw == logicalW && lh == logicalH) {
            logicalMatch = m;
        }
    }
    CGDisplayModeRef chosen = exactMatch ?: (pixelHiDPIMatch ?: logicalMatch);
    BOOL exactOk = NO;
    if (chosen) {
        CGError err = CGDisplaySetDisplayMode(self.displayID, chosen, NULL);
        exactOk = (exactMatch != NULL && err == kCGErrorSuccess);
        id_diag_log(
            "vd_set_mode",
            @"displayID=%u req=%ux%u wantPix=%ux%u chosen=%zux%zu(%zux%zu) err=%d",
            self.displayID,
            logicalW,
            logicalH,
            wantPixW,
            wantPixH,
            CGDisplayModeGetWidth(chosen),
            CGDisplayModeGetHeight(chosen),
            CGDisplayModeGetPixelWidth(chosen),
            CGDisplayModeGetPixelHeight(chosen),
            (int)err
        );
    } else {
        NSMutableString *avail = [NSMutableString string];
        for (CFIndex i = 0; i < count && i < 12; i++) {
            CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
            [avail appendFormat:@"%zux%zu(%zux%zu) ",
                CGDisplayModeGetWidth(m),
                CGDisplayModeGetHeight(m),
                CGDisplayModeGetPixelWidth(m),
                CGDisplayModeGetPixelHeight(m)];
        }
        id_diag_log(
            "vd_set_mode_miss",
            @"displayID=%u req=%ux%u wantPix=%ux%u count=%ld avail=[%@]",
            self.displayID,
            logicalW,
            logicalH,
            wantPixW,
            wantPixH,
            (long)count,
            avail
        );
    }
    CFRelease(modes);
    return exactOk;
}

- (BOOL)applyWidth:(uint32_t)width height:(uint32_t)height {
    if (!self.displayObj) return NO;
    Class modeCls = NSClassFromString(@"CGVirtualDisplayMode");
    if (![modeCls instancesRespondToSelector:@selector(initWithWidth:height:refreshRate:)]) return NO;

    NSMutableArray *modeList = [NSMutableArray array];
    // When HiDPI is requested, explicitly publish BOTH the 2x backing pixel mode (2w x 2h) AND
    // the 1x logical mode (w x h) so WindowServer reliably exposes `w x h @ 2x` even for non-16-
    // aligned resolutions like 1440x1080 (2880x2160) on macOS 12-15+.
    if (self.hiDPI >= 2 && (width * 2) <= 7680 && (height * 2) <= 4320) {
        id pixMode = [(id<IDCGVirtualDisplayModeProto>)[modeCls alloc] initWithWidth:(NSUInteger)(width * 2)
                                                                              height:(NSUInteger)(height * 2)
                                                                         refreshRate:60.0];
        if (pixMode) [modeList addObject:pixMode];
    }
    id logMode = [(id<IDCGVirtualDisplayModeProto>)[modeCls alloc] initWithWidth:(NSUInteger)width
                                                                          height:(NSUInteger)height
                                                                     refreshRate:60.0];
    if (logMode) [modeList addObject:logMode];
    if (modeList.count == 0) return NO;

    Class settingsCls = NSClassFromString(@"CGVirtualDisplaySettings");
    id settings = [settingsCls new];
    [settings setValue:@(self.hiDPI >= 2 ? 1 : 0) forKey:@"hiDPI"];
    [settings setValue:modeList forKey:@"modes"];

    if (![self.displayObj respondsToSelector:@selector(applySettings:)]) return NO;
    BOOL ok = [(id<IDCGVirtualDisplayProto>)self.displayObj applySettings:settings];
    id_diag_log("vd_apply", @"req=%ux%u hiDPI=%u modes=%lu ok=%d displayID=%u", width, height, self.hiDPI, (unsigned long)modeList.count, ok ? 1 : 0, self.displayID);
    if (ok) {
        self.lastModeMatchedExact = [self selectMatchingCGDisplayModeLogicalW:width logicalH:height];
    } else {
        self.lastModeMatchedExact = NO;
    }
    return ok;
}
@end

