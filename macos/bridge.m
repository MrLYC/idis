#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <IOSurface/IOSurface.h>
#import <VideoToolbox/VideoToolbox.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreBluetooth/CoreBluetooth.h>
#import <IOBluetooth/IOBluetooth.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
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
            }
            break;
        default:
            break;
    }
}

@implementation IDBonjourRunner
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
    }
}

- (void)netServiceDidStop:(NSNetService *)sender {
    (void)sender;
}

- (void)threadMain {
    @autoreleasepool {
        NSRunLoop *rl = [NSRunLoop currentRunLoop];
        [self publishFreshOnRunLoop:rl];
        while (!atomic_load_explicit(&_stopped, memory_order_acquire)) {
            BOOL ran = [rl runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.25]];
            if (!ran && !atomic_load_explicit(&_stopped, memory_order_acquire)) {
                usleep(250000);
            }
            uint64_t due = atomic_load_explicit(&_republishAfterNs, memory_order_acquire);
            if (due != 0 && id_monotonic_ns() >= due) {
                if (atomic_compare_exchange_strong_explicit(
                        &_republishAfterNs, &due, 0, memory_order_acq_rel, memory_order_acquire)
                    && !atomic_load_explicit(&_stopped, memory_order_acquire)) {
                    id_diag_log("bonjour_republish", @"name=%@", self.serviceName);
                    [self publishFreshOnRunLoop:rl];
                }
            }
        }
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
        NSDictionary *opts = @{ (__bridge NSString *)kCGDisplayShowDuplicateLowResolutionModes: @YES };
        CFArrayRef modes = NULL;
        for (int attempt = 0; attempt < 8; attempt++) {
            modes = CGDisplayCopyAllDisplayModes((CGDirectDisplayID)display_id, (__bridge CFDictionaryRef)opts);
            if (modes && CFArrayGetCount(modes) > 0) {
                break;
            }
            if (modes) {
                CFRelease(modes);
                modes = NULL;
            }
            usleep(40000);
        }
        if (!modes) {
            printf("modes_null\n");
            fflush(stdout);
            return 1;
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
            if (lw == logical_w && lh == logical_h && pw == pixel_w && ph == pixel_h) {
                exactMatch = m;
                break;
            }
            if (!pixelHiDPIMatch && pixel_w > logical_w && pw == pixel_w && ph == pixel_h && lw < pw) {
                pixelHiDPIMatch = m;
            }
            if (!logicalMatch && lw == logical_w && lh == logical_h) {
                logicalMatch = m;
            }
        }

        CGDisplayModeRef chosen = exactMatch ?: (pixelHiDPIMatch ?: logicalMatch);
        int32_t rc = 1;
        if (chosen) {
            CGError err = CGDisplaySetDisplayMode((CGDirectDisplayID)display_id, chosen, NULL);
            printf(
                "%s chosen=%zux%zu(%zux%zu) err=%d count=%ld\n",
                exactMatch ? "exact" : (pixelHiDPIMatch ? "hidpi_pix" : "logical"),
                CGDisplayModeGetWidth(chosen),
                CGDisplayModeGetHeight(chosen),
                CGDisplayModeGetPixelWidth(chosen),
                CGDisplayModeGetPixelHeight(chosen),
                (int)err,
                (long)count
            );
            if (err == kCGErrorSuccess) {
                rc = exactMatch ? 0 : 2;
            }
        } else {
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
    [desc setValue:dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0) forKey:@"queue"];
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
    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (!cs) cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(
        base,
        w,
        h,
        8,
        bpr,
        cs,
        (CGBitmapInfo)(kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst)
    );
    if (cs) CGColorSpaceRelease(cs);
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
- (void)handleVTEncodeFailure:(OSStatus)status isRefine:(BOOL)isRefine;
- (void)scheduleCaptureRestartAfterMs:(int64_t)delayMs targetW:(uint32_t)targetW targetH:(uint32_t)targetH attempt:(int)attempt;
- (void)processFallbackPixelBuffer:(CVPixelBufferRef)pb sourceTag:(const char *)sourceTag;
- (void)startFallbackPollLockedWithFilter:(id)filter config:(id)cfg width:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps;
- (BOOL)startCoreGraphicsFallbackLockedWithFilter:(id)filter config:(id)cfg width:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps showCursor:(BOOL)showCursor;
@end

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

        // Safely obtain a contiguous view of the CMBlockBuffer.
        // VideoToolbox frequently returns multi-segment (non-contiguous) CMBlockBuffers for large
        // high-detail desktop I-frames; passing NULL for lengthAtOffsetOut and reading up to totalLen
        // would read past the first segment into unrelated memory and corrupt the H.264 bitstream.
        size_t lengthAtOffset = 0;
        size_t totalLen = 0;
        char *rawPtr = NULL;
        NSMutableData *contiguousCopy = nil;
        if (CMBlockBufferGetDataPointer(dataBuf, 0, &lengthAtOffset, &totalLen, &rawPtr) != kCMBlockBufferNoErr || !rawPtr || totalLen == 0) {
            return;
        }
        if (lengthAtOffset < totalLen) {
            contiguousCopy = [NSMutableData dataWithLength:totalLen];
            if (!contiguousCopy || CMBlockBufferCopyDataBytes(dataBuf, 0, totalLen, contiguousCopy.mutableBytes) != kCMBlockBufferNoErr) {
                return;
            }
            rawPtr = (char *)contiguousCopy.mutableBytes;
        }

        // Single-pass scan: count VCL bytes (allowing NAL type 5 IDR and NAL type 1 P-slice in IPPP mode)
        // and verify whether this frame is an IDR keyframe before allocating a single output buffer.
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
                return;
            }
            uint8_t nalType = ((uint8_t)rawPtr[offset]) & 0x1F;
            if (nalType == 5) {
                hasIDR = YES;
                vclOutLen += 4 + nalLen;
            } else if (nalType == 1 && !ctrl.allIntra) {
                hasP = YES;
                vclOutLen += 4 + nalLen;
            }
            offset += nalLen;
        }

        if ((!hasIDR && !hasP) || vclOutLen == 0) {
            id_diag_log("vt_drop", @"reason=no_vcl refine=%d totalLen=%zu", isRefineFrame ? 1 : 0, totalLen);
            return;
        }

        CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
        size_t psOutLen = 0;
        BOOL hasSPS = NO;
        BOOL hasPPS = NO;
        size_t psCount = 0;
        if (hasIDR && fmt) {
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, NULL, NULL, &psCount, NULL);
            for (size_t i = 0; i < psCount; i++) {
                const uint8_t *psPtr = NULL;
                size_t psLen = 0;
                if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &psPtr, &psLen, NULL, NULL) == noErr && psPtr && psLen > 0) {
                    uint8_t psType = psPtr[0] & 0x1F;
                    if (psType == 7) hasSPS = YES;
                    if (psType == 8) hasPPS = YES;
                    psOutLen += 4 + psLen;
                }
            }
        }
        if (hasIDR && (!hasSPS || !hasPPS)) {
            id_diag_log("vt_drop", @"reason=missing_ps refine=%d sps=%d pps=%d", isRefineFrame ? 1 : 0, hasSPS ? 1 : 0, hasPPS ? 1 : 0);
            return;
        }

        // Single allocation & single write pass for SPS + PPS (on IDR) + VCL slices.
        NSMutableData *annexB = [NSMutableData dataWithCapacity:psOutLen + vclOutLen];
        if (hasIDR && fmt) {
            for (size_t i = 0; i < psCount; i++) {
                const uint8_t *psPtr = NULL;
                size_t psLen = 0;
                if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &psPtr, &psLen, NULL, NULL) == noErr && psPtr && psLen > 0) {
                    [annexB appendBytes:kAnnexBStartCode length:4];
                    [annexB appendBytes:psPtr length:psLen];
                }
            }
        }
        offset = 0;
        while (offset + 4 <= totalLen) {
            uint32_t nalLen = 0;
            memcpy(&nalLen, rawPtr + offset, 4);
            nalLen = CFSwapInt32BigToHost(nalLen);
            offset += 4;
            uint8_t nalType = ((uint8_t)rawPtr[offset]) & 0x1F;
            if (nalType == 5 || (nalType == 1 && !ctrl.allIntra)) {
                [annexB appendBytes:kAnnexBStartCode length:4];
                [annexB appendBytes:(rawPtr + offset) length:nalLen];
            }
            offset += nalLen;
        }

        if (annexB.length > 0) {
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
                id_diag_log("vt_refine_emitted", @"dims=%ux%u bytes=%zu nonContig=%d", w, h, (size_t)annexB.length, contiguousCopy != nil ? 1 : 0);
            }
            IDFrameCallback cb = ctrl.callback;
            void *ctx = ctrl.callbackCtx;
            if (cb && !atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) {
                cb(ctx, w, h, w * 4, hasIDR ? 1 : 0, (const uint8_t *)annexB.bytes, (size_t)annexB.length);
            }
        }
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
            if (!strongSelf
                || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)
                || atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) != startGen) {
                return;
            }
            if (atomic_exchange_explicit(&strongSelf->_fallbackBusy, YES, memory_order_acq_rel)) {
                return;
            }
            if (canUseSCScreenshot) {
                [(Class<IDSCScreenshotManagerProto>)ssCls captureImageWithFilter:filter
                                                                   configuration:cfg
                                                               completionHandler:^(CGImageRef _Nullable img, NSError * _Nullable err) {
                    @autoreleasepool {
                        if (img) {
                            CGImageRetain(img);
                            dispatch_async(strongSelf.queue, ^{
                                @autoreleasepool {
                                    CVPixelBufferRef pb = id_pixel_buffer_from_cgimage(img, w, h);
                                    CGImageRelease(img);
                                    if (pb) {
                                        [strongSelf processFallbackPixelBuffer:pb sourceTag:(targetWinID != 0 ? "window_sc_screenshot" : "sc_screenshot")];
                                        CVPixelBufferRelease(pb);
                                    }
                                    atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
                                }
                            });
                        } else {
                            if (err) {
                                id_diag_log("fallback_sc_screenshot_err", @"windowID=%u err=%@", targetWinID, err.localizedDescription);
                            }
                            CGImageRef cgImg = NULL;
                            const char *cgTag = "cg_image";
                            if (targetWinID != 0 && cgWinCreateImage) {
                                cgImg = cgWinCreateImage(
                                    CGRectNull,
                                    kCGWindowListOptionIncludingWindow,
                                    (CGWindowID)targetWinID,
                                    kCGWindowImageBoundsIgnoreFraming | kCGWindowImageBestResolution
                                );
                                cgTag = "window_cg_image";
                            } else if (cgCreateImage) {
                                cgImg = cgCreateImage(targetID);
                            }
                            if (cgImg) {
                                dispatch_async(strongSelf.queue, ^{
                                    @autoreleasepool {
                                        CVPixelBufferRef pb = id_pixel_buffer_from_cgimage(cgImg, w, h);
                                        CGImageRelease(cgImg);
                                        if (pb) {
                                            [strongSelf processFallbackPixelBuffer:pb sourceTag:cgTag];
                                            CVPixelBufferRelease(pb);
                                        }
                                        atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
                                    }
                                });
                                return;
                            }
                            atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
                        }
                    }
                }];
            } else if (targetWinID != 0 && cgWinCreateImage) {
                CGImageRef cgImg = cgWinCreateImage(
                    CGRectNull,
                    kCGWindowListOptionIncludingWindow,
                    (CGWindowID)targetWinID,
                    kCGWindowImageBoundsIgnoreFraming | kCGWindowImageBestResolution
                );
                if (cgImg) {
                    CVPixelBufferRef pb = id_pixel_buffer_from_cgimage(cgImg, w, h);
                    CGImageRelease(cgImg);
                    if (pb) {
                        [strongSelf processFallbackPixelBuffer:pb sourceTag:"window_cg_image"];
                        CVPixelBufferRelease(pb);
                    }
                }
                atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
            } else if (cgCreateImage) {
                CGImageRef cgImg = cgCreateImage(targetID);
                if (cgImg) {
                    CVPixelBufferRef pb = id_pixel_buffer_from_cgimage(cgImg, w, h);
                    CGImageRelease(cgImg);
                    if (pb) {
                        [strongSelf processFallbackPixelBuffer:pb sourceTag:"cg_image"];
                        CVPixelBufferRelease(pb);
                    }
                }
                atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
            } else {
                atomic_store_explicit(&strongSelf->_fallbackBusy, NO, memory_order_release);
            }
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

// Must only be called on `self.lifecycleQueue`.
- (BOOL)startScreenCaptureKitLockedWithWidth:(uint32_t)w height:(uint32_t)h {
    if (@available(macOS 12.3, *)) {
        CGDirectDisplayID targetID = self.displayID;
        uint32_t fps = self.fps > 0 ? self.fps : 30;
        BOOL hasVirtual = (self.virtualDisplay != nil);
        // Cold-start CGVirtualDisplay registration in ScreenCaptureKit can take ~3-4s on macOS 15+.
        // Do NOT pre-block on `CGPreflightScreenCaptureAccess()`, which frequently false-negatives
        // for CLI binaries launched under an authorized terminal on macOS 14/15; instead let
        // `SCShareableContent` report real `-3801` (SCStreamErrorUserDeclined) if actually denied.
        int maxAttempts = hasVirtual ? 15 : 2;
        uint32_t tier = atomic_load_explicit(&_captureTier, memory_order_acquire);

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            if (atomic_load_explicit(&_stopped, memory_order_acquire)
                || atomic_load_explicit(&_sleeping, memory_order_acquire)
                || atomic_load_explicit(&_paused, memory_order_acquire)) {
                return NO;
            }
            if (attempt > 0) {
                uint32_t delayUs = (uint32_t)(120000 + attempt * 50000);
                if (delayUs > 450000) delayUs = 450000;
                usleep((useconds_t)delayUs);
            }

            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            uint64_t startGen = atomic_load_explicit(&_generation, memory_order_acquire);
            __block BOOL ok = NO;
            __block BOOL displayMissing = NO;
            __block BOOL permissionDenied = NO;
            __block BOOL wantCgFallback = NO;
            __block id fallbackFilter = nil;
            __block id fallbackCfg = nil;
            __block uint32_t fallbackW = w;
            __block uint32_t fallbackH = h;
            __block BOOL fallbackCursor = atomic_load_explicit(&_atomicShowCursor, memory_order_acquire);
            __block _Atomic BOOL timedOut = NO;

            BOOL isSingleWindow = (self.windowID != 0);
            uint32_t targetWinID = self.windowID;
            [SCShareableContent getShareableContentExcludingDesktopWindows:isSingleWindow
                                                       onScreenWindowsOnly:!isSingleWindow
                                                         completionHandler:^(SCShareableContent *content, NSError *error) {
                @autoreleasepool {
                    if (atomic_load_explicit(&timedOut, memory_order_acquire)
                        || atomic_load_explicit(&self->_stopped, memory_order_acquire)
                        || atomic_load_explicit(&self->_generation, memory_order_acquire) != startGen) {
                        dispatch_semaphore_signal(sem);
                        return;
                    }
                    if (error || !content) {
                        if (error && error.code == -3801) {
                            permissionDenied = YES;
                            atomic_store_explicit(&gLastScreenCaptureDenied, YES, memory_order_release);
                            id_diag_log("sc_permission_denied", @"attempt=%d targetID=%u code=%ld err=%@", attempt, targetID, (long)error.code, error.localizedDescription);
                        } else {
                            id_diag_log("sc_content_err", @"attempt=%d code=%ld err=%@", attempt, error ? (long)error.code : 0L, error ? error.localizedDescription : @"nil");
                        }
                        dispatch_semaphore_signal(sem);
                        return;
                    }
                    atomic_store_explicit(&gLastScreenCaptureDenied, NO, memory_order_release);
                    SCContentFilter *filter = nil;
                    CGRect scFrame = CGRectZero;
                    uint32_t foundID = 0;
                    if (isSingleWindow) {
                        SCWindow *foundWin = nil;
                        for (SCWindow *win in content.windows) {
                            if (win.windowID == targetWinID) {
                                foundWin = win;
                                break;
                            }
                        }
                        if (!foundWin || foundWin.frame.size.width < 64.0 || foundWin.frame.size.height < 64.0) {
                            displayMissing = YES;
                            id_diag_log("sc_window_missing", @"attempt=%d windowID=%u count=%lu", attempt, targetWinID, (unsigned long)content.windows.count);
                            dispatch_semaphore_signal(sem);
                            return;
                        }
                        scFrame = foundWin.frame;
                        uint32_t lw = ((uint32_t)llround(scFrame.size.width)) & ~1u;
                        uint32_t lh = ((uint32_t)llround(scFrame.size.height)) & ~1u;
                        if (lw >= 64 && lh >= 64) {
                            self.lastWindowLogW = lw;
                            self.lastWindowLogH = lh;
                            self.requestedLogicalW = lw;
                            self.requestedLogicalH = lh;
                        }
                        foundID = foundWin.windowID;
                        filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:foundWin];
                    } else {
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
                                displayMissing = YES;
                                id_diag_log("sc_virtual_display_missing", @"attempt=%d targetID=%u count=%lu", attempt, targetID, (unsigned long)content.displays.count);
                                dispatch_semaphore_signal(sem);
                                return;
                            }
                            found = content.displays.firstObject;
                        }
                        if (!found) {
                            dispatch_semaphore_signal(sem);
                            return;
                        }
                        scFrame = found.frame;
                        if (hasVirtual && (scFrame.size.width < 320.0 || scFrame.size.height < 240.0)) {
                            // Intel macOS (x86_64) briefly exposes newly created CGVirtualDisplays in
                            // SCShareableContent with a 1x1 placeholder frame before WindowServer commits
                            // the real mode; starting SCStream against a 1x1 SCDisplay yields 0 frames
                            // forever. Treat <320x240 as not-yet-ready and retry until the real mode lands.
                            displayMissing = YES;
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
                            dispatch_semaphore_signal(sem);
                            return;
                        }
                        foundID = found.displayID;
                        filter = [[SCContentFilter alloc] initWithDisplay:found excludingWindows:@[]];
                    }
                    if (scFrame.size.width > 0.0 && scFrame.size.height > 0.0) {
                        os_unfair_lock_lock(&self->_boundsLock);
                        self->_scDisplayFrame = scFrame;
                        os_unfair_lock_unlock(&self->_boundsLock);
                    }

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
                    BOOL wantCursor = atomic_load_explicit(&self->_atomicShowCursor, memory_order_acquire);
                    cfg.showsCursor = wantCursor;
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
                    atomic_store_explicit(&self->_scConfiguredFps, fps > 0 ? fps : 30, memory_order_release);
                    cfg.queueDepth = 4;

                    if (tier >= 2 && !isSingleWindow) {
                        wantCgFallback = YES;
                        fallbackFilter = filter;
                        fallbackCfg = cfg;
                        fallbackW = cfgW;
                        fallbackH = cfgH;
                        fallbackCursor = wantCursor;
                        dispatch_semaphore_signal(sem);
                        return;
                    }

                    SCStream *stream = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:self];
                    NSError *addErr = nil;
                    if (![stream addStreamOutput:self type:SCStreamOutputTypeScreen sampleHandlerQueue:self.queue error:&addErr]) {
                        id_diag_log("sc_add_output_err", @"tier=%u err=%@", tier, addErr ? addErr.localizedDescription : @"nil");
                        dispatch_semaphore_signal(sem);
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
                            BOOL stale = atomic_load_explicit(&timedOut, memory_order_acquire)
                                || atomic_load_explicit(&self->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&self->_generation, memory_order_acquire) != startGen;
                            if (!startErr && !stale) {
                                self.scStream = stream;
                                self.windowScaleRebuildPending = NO;
                                ok = YES;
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
                                ok ? 1 : 0,
                                startErr ? startErr.localizedDescription : @"none"
                            );
                            dispatch_semaphore_signal(sem);
                        }
                    }];
                }
            }];

            long waitRes = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
            if (waitRes != 0) {
                atomic_store_explicit(&timedOut, YES, memory_order_release);
                id_diag_log("sc_start_timeout", @"attempt=%d tier=%u targetID=%u", attempt, tier, targetID);
            }
            if (wantCgFallback && !permissionDenied) {
                ok = [self startCoreGraphicsFallbackLockedWithFilter:fallbackFilter
                                                              config:fallbackCfg
                                                               width:fallbackW
                                                              height:fallbackH
                                                                 fps:fps
                                                          showCursor:fallbackCursor];
            }
            if (ok) {
                if (isSingleWindow) {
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
                                if (!strongWin
                                    || atomic_load_explicit(&strongWin->_stopped, memory_order_acquire)
                                    || atomic_load_explicit(&strongWin->_sleeping, memory_order_acquire)
                                    || atomic_load_explicit(&strongWin->_paused, memory_order_acquire)
                                    || atomic_load_explicit(&strongWin->_generation, memory_order_acquire) != startGen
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
                uint32_t maxWatchTier = isSingleWindow ? 1u : 2u;
                if (tier < maxWatchTier) {
                    // First-frame watchdog with automatic escalation for Intel/AMD Macs where
                    // SCStream starts cleanly yet emits 0 frames:
                    //   Tier 0 (NV12) --1.5s--> Tier 1 (minimal 32BGRA) --2.0s--> Tier 2 (CGDisplayStream / Screenshot fallback)
                    // Pass attempt:0 so escalation reuses the existing online CGVirtualDisplay
                    // WITHOUT re-applying display modes or flickering the Mac's main screen.
                    uint64_t watchDelayMs = (tier == 0) ? 1500ULL : 2000ULL;
                    __weak typeof(self) weakWatch = self;
                    dispatch_after(
                        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(watchDelayMs * NSEC_PER_MSEC)),
                        self.lifecycleQueue,
                        ^{
                            @autoreleasepool {
                                IDCaptureController *strongWatch = weakWatch;
                                if (!strongWatch
                                    || atomic_load_explicit(&strongWatch->_stopped, memory_order_acquire)
                                    || atomic_load_explicit(&strongWatch->_sleeping, memory_order_acquire)
                                    || atomic_load_explicit(&strongWatch->_paused, memory_order_acquire)
                                    || atomic_load_explicit(&strongWatch->_windowResizePending, memory_order_acquire)
                                    || atomic_load_explicit(&strongWatch->_generation, memory_order_acquire) != startGen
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
            if (permissionDenied) {
                return NO;
            }
            if (displayMissing && hasVirtual && self.virtualDisplay && attempt == 1 && !self.virtualDisplay.lastModeMatchedExact) {
                [self.virtualDisplay selectMatchingCGDisplayModeLogicalW:self.requestedLogicalW
                                                                logicalH:self.requestedLogicalH];
            }
            int nonMissingLimit = hasVirtual ? 3 : 1;
            if (!displayMissing && attempt >= nonMissingLimit) break;
        }
        return NO;
    }
    return NO;
}

- (BOOL)ensureVirtualDisplayOnlineForceRecreate:(BOOL)forceRecreate {
    if (!self.useVirtualDisplay) return YES;
    uint32_t logW = self.requestedLogicalW >= 320 ? self.requestedLogicalW : 1024;
    uint32_t logH = self.requestedLogicalH >= 240 ? self.requestedLogicalH : 768;

    BOOL online = (self.virtualDisplay != nil
                   && self.displayID != kCGNullDirectDisplay
                   && CGDisplayIsOnline(self.displayID));
    if (online && !forceRecreate) {
        // Avoid calling `applySettings:` / `CGDisplaySetDisplayMode` when the virtual display is
        // already online at the requested geometry & HiDPI scale — redundant mode-set calls force
        // WindowServer to flash the Mac's primary display on Intel hardware!
        CGRect curBounds = CGDisplayBounds(self.displayID);
        if (curBounds.size.width < 320.0 || curBounds.size.height < 240.0) {
            os_unfair_lock_lock(&self->_boundsLock);
            curBounds = self->_scDisplayFrame;
            os_unfair_lock_unlock(&self->_boundsLock);
        }
        uint32_t curW = (uint32_t)llround(curBounds.size.width);
        uint32_t curH = (uint32_t)llround(curBounds.size.height);
        BOOL sameDims = (curW >= 320 && curH >= 240
                         && abs((int)curW - (int)logW) <= 2
                         && abs((int)curH - (int)logH) <= 2);
        if (sameDims && self.virtualDisplay.hiDPI == self.hiDPI) {
            return YES;
        }
        self.virtualDisplay.hiDPI = self.hiDPI;
        [self.virtualDisplay applyWidth:logW height:logH];
        return YES;
    }

    id_diag_log("vd_recreate", @"oldID=%u online=%d force=%d req=%ux%u hiDPI=%u",
                self.displayID, online ? 1 : 0, forceRecreate ? 1 : 0, logW, logH, self.hiDPI);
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
    uint32_t expectedW = (logW * self.hiDPI) & ~1u;
    uint32_t expectedH = (logH * self.hiDPI) & ~1u;
    BOOL modeSelected = vd.lastModeMatchedExact;
    for (int i = 0; i < 12; i++) {
        if (atomic_load_explicit(&_stopped, memory_order_acquire)) return NO;
        if (!modeSelected && (i == 0 || i == 2 || i == 5)) {
            modeSelected = [vd selectMatchingCGDisplayModeLogicalW:logW logicalH:logH];
        }
        usleep(40000);
        uint32_t mlw = 0, mlh = 0, mpw = 0, mph = 0;
        [self queryDisplayLogicalWidth:&mlw logicalHeight:&mlh pixelWidth:&mpw pixelHeight:&mph];
        CGRect curBounds = CGDisplayBounds(self.displayID);
        uint32_t bw = (uint32_t)llround(curBounds.size.width);
        uint32_t bh = (uint32_t)llround(curBounds.size.height);
        if ((mlw == logW && mlh == logH && mpw == expectedW && mph == expectedH)
            || (modeSelected && bw == logW && bh == logH)) {
            break;
        }
    }
    return YES;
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
                if (!strongSelf) return;
                if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                    || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                    || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
                    return;
                }
                if (atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) != myGen) {
                    return;
                }
                if (id_is_screen_locked()) {
                    // Screen is locked: avoid thrashing SCShareableContent; unlock observer will trigger immediately on unlock.
                    id_diag_log("sc_restart_deferred_locked", @"attempt=%d", attempt);
                    [strongSelf scheduleCaptureRestartAfterMs:2500 targetW:targetW targetH:targetH attempt:attempt];
                    return;
                }
                [strongSelf stopScreenCaptureKitLocked];

                __block uint32_t w = targetW;
                __block uint32_t h = targetH;
                __block BOOL vdOk = YES;
                __block BOOL encOk = NO;
                dispatch_sync(strongSelf.queue, ^{
                    if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)) {
                        return;
                    }
                    if (strongSelf.useVirtualDisplay) {
                        vdOk = [strongSelf ensureVirtualDisplayOnlineForceRecreate:(attempt >= 2)];
                        if (!vdOk) return;
                    }
                    uint32_t minW = strongSelf.windowID != 0 ? 128u : 320u;
                    uint32_t minH = strongSelf.windowID != 0 ? 96u : 240u;
                    if (w < minW || h < minH) {
                        uint32_t logW = strongSelf.requestedLogicalW >= minW ? strongSelf.requestedLogicalW : (strongSelf.windowID != 0 ? 640u : 1024u);
                        uint32_t logH = strongSelf.requestedLogicalH >= minH ? strongSelf.requestedLogicalH : (strongSelf.windowID != 0 ? 480u : 768u);
                        [strongSelf computeCapturePixelWidth:&w height:&h logicalWidth:logW logicalHeight:logH];
                    }
                    encOk = [strongSelf createEncoderWidth:w height:h];
                });

                BOOL ok = NO;
                if (vdOk && encOk
                    && !atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                    && !atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                    && atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) == myGen) {
                    ok = [strongSelf startScreenCaptureKitLockedWithWidth:w height:h];
                }
                if (!ok
                    && !atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                    && !atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                    && atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) == myGen) {
                    CGRect winCheckRect = CGRectZero;
                    BOOL winGone = (strongSelf.windowID != 0 && attempt >= 2 && !id_query_window_bounds(strongSelf.windowID, &winCheckRect));
                    if (atomic_load_explicit(&gLastScreenCaptureDenied, memory_order_acquire) || attempt >= 6 || winGone) {
                        id_diag_log("sc_restart_stopped", @"attempt=%d denied=%d vdOk=%d encOk=%d winGone=%d", attempt, atomic_load_explicit(&gLastScreenCaptureDenied, memory_order_acquire) ? 1 : 0, vdOk ? 1 : 0, encOk ? 1 : 0, winGone ? 1 : 0);
                        if (strongSelf.windowID != 0 && strongSelf.queue) {
                            dispatch_async(strongSelf.queue, ^{
                                [strongSelf notifyCaptureEndedLocked];
                            });
                        }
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
                        SCStreamConfiguration *cfg = [SCStreamConfiguration new];
                        cfg.width = nextW;
                        cfg.height = nextH;
                        cfg.scalesToFit = YES;
                        id_configure_sc_capture_resolution(cfg, YES, nextW, nextH, cachedScFrame);
                        if (curTier == 0) {
                            cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
                            cfg.colorSpaceName = kCGColorSpaceSRGB;
                            cfg.colorMatrix = kCVImageBufferYCbCrMatrix_ITU_R_709_2;
                        } else {
                            cfg.pixelFormat = kCVPixelFormatType_32BGRA;
                        }
                        cfg.minimumFrameInterval = id_sc_min_frame_interval(effFps);
                        cfg.queueDepth = 4;
                        cfg.showsCursor = atomic_load_explicit(&strongSelf->_atomicShowCursor, memory_order_acquire);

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

- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer ofType:(SCStreamOutputType)type API_AVAILABLE(macos(12.3)) {
    (void)stream;
    if (atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)
        || type != SCStreamOutputTypeScreen) return;
    CVPixelBufferRef pb = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (!pb) {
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
            uint64_t curGen = atomic_load_explicit(&_generation, memory_order_acquire);
            __weak typeof(self) weakSelf = self;
            dispatch_async(self.lifecycleQueue, ^{
                @autoreleasepool {
                    IDCaptureController *strongSelf = weakSelf;
                    if (!strongSelf
                        || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)
                        || atomic_load_explicit(&strongSelf->_generation, memory_order_acquire) != curGen) {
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
        return;
    }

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

    uint32_t pbW = (uint32_t)CVPixelBufferGetWidth(pb) & ~1u;
    uint32_t pbH = (uint32_t)CVPixelBufferGetHeight(pb) & ~1u;
    double scScaleFactor = 0.0;
    double scContentScale = 0.0;
    CGRect scContentRect = CGRectZero;
    if (@available(macOS 12.3, *)) {
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
        if (attachments && CFArrayGetCount(attachments) > 0) {
            NSDictionary *att = (__bridge NSDictionary *)CFArrayGetValueAtIndex(attachments, 0);
            NSNumber *sf = att[SCStreamFrameInfoScaleFactor];
            if (sf) scScaleFactor = sf.doubleValue;
            NSNumber *cs = att[SCStreamFrameInfoContentScale];
            if (cs) scContentScale = cs.doubleValue;
            CFDictionaryRef crDict = (__bridge CFDictionaryRef)att[SCStreamFrameInfoContentRect];
            if (crDict) {
                CGRectMakeWithDictionaryRepresentation(crDict, &scContentRect);
            }
        }
    }

    // Single-window capture: detect live window resize via zero-IPC SCStreamFrameInfoContentRect
    // (plus 1Hz WindowServer heartbeat) and apply via lightweight updateConfiguration: 200ms after
    // drag settles, with a 1s max-freeze cap so continuously animated windows never stall forever.
    self.modeCheckCounter++;
    if (self.windowID != 0) {
        BOOL scaleChanged = NO;
        if (scScaleFactor >= 0.75) {
            double clampedSf = scScaleFactor > 2.0 ? 2.0 : (scScaleFactor < 1.0 ? 1.0 : scScaleFactor);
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
        BOOL resizePending = atomic_load_explicit(&_windowResizePending, memory_order_acquire);
        BOOL shouldQueryBounds = contentRectChanged
            || scaleChanged
            || (resizePending && (self.modeCheckCounter % 3 == 0))
            || (self.modeCheckCounter % 30 == 0);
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
                uint32_t liveW = ((uint32_t)llround(liveWinBounds.size.width)) & ~1u;
                uint32_t liveH = ((uint32_t)llround(liveWinBounds.size.height)) & ~1u;
                if (liveW >= 64 && liveH >= 64) {
                    int32_t dw = (int32_t)liveW - (int32_t)self.lastWindowLogW;
                    int32_t dh = (int32_t)liveH - (int32_t)self.lastWindowLogH;
                    if (dw < 0) dw = -dw;
                    if (dh < 0) dh = -dh;
                    if (dw >= 2 || dh >= 2 || scaleChanged) {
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
                            return;
                        }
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
                            if (atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                                || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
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
                        return;
                    }
                }
            } else {
                self.windowMissingChecks++;
                if (self.windowMissingChecks >= 2) {
                    self.windowMissingChecks = 0;
                    id_diag_log("sc_window_gone_in_stream", @"windowID=%u", self.windowID);
                    [self notifyCaptureEndedLocked];
                    return;
                }
            }
        }
        if (atomic_load_explicit(&_windowResizePending, memory_order_acquire)) {
            return;
        }
    }

    // Periodically check if the user changed the virtual display's resolution in macOS System Settings.
    if (self.virtualDisplay && (self.modeCheckCounter % 15 == 0)) {
        uint32_t modeLogW = 0, modeLogH = 0, modeW = 0, modeH = 0;
        [self queryDisplayLogicalWidth:&modeLogW logicalHeight:&modeLogH pixelWidth:&modeW pixelHeight:&modeH];
        if (modeW >= 320 && modeH >= 240 && (modeW != self.lastModePixW || modeH != self.lastModePixH)) {
            uint32_t wantLogW = self.requestedLogicalW;
            uint32_t wantLogH = self.requestedLogicalH;
            uint32_t wantPixW = (wantLogW * (self.hiDPI >= 2 ? 2 : 1)) & ~1u;
            uint32_t wantPixH = (wantLogH * (self.hiDPI >= 2 ? 2 : 1)) & ~1u;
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
                && wantLogW >= 320 && wantLogH >= 240
                && (modeLogW != wantLogW || modeLogH != wantLogH || modeW != wantPixW || modeH != wantPixH)) {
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
                return;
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
            return;
        }
    }

    BOOL firstPb = !atomic_exchange_explicit(&_loggedFirstPb, YES, memory_order_acq_rel);
    if (firstPb || pbW != self.encWidth || pbH != self.encHeight) {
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
        uint32_t minHealLogW = self.windowID != 0 ? 64u : 320u;
        uint32_t minHealLogH = self.windowID != 0 ? 64u : 240u;
        uint32_t minHealPixW = self.windowID != 0 ? 128u : 320u;
        uint32_t minHealPixH = self.windowID != 0 ? 96u : 240u;
        if (firstPb && effLogW >= minHealLogW && effLogH >= minHealLogH && scScaleFactor >= 0.5) {
            // Single windows respect `self.hiDPI` (1x logical with SCCaptureResolutionNominal vs 2x Retina);
            // using raw `scScaleFactor` on `hiDPI=1` would falsely heal 1x -> 2x in a loop!
            double healScale = (self.windowID != 0)
                ? id_window_effective_scale(scScaleFactor, scFrame, self.hiDPI)
                : scScaleFactor;
            uint32_t realPixW = ((uint32_t)llround((double)effLogW * healScale)) & ~1u;
            uint32_t realPixH = ((uint32_t)llround((double)effLogH * healScale)) & ~1u;
            uint32_t healW = MAX(minHealPixW, realPixW);
            uint32_t healH = MAX(minHealPixH, realPixH);
            clamp_encoded_dimensions_min(&healW, &healH, self.maxPixelEdge, minHealPixW, minHealPixH);
            BOOL needsHeal = (self.windowID != 0)
                ? (realPixW >= minHealPixW && realPixH >= minHealPixH
                    && (pbW > healW + 8 || pbH > healH + 8 || pbW + 8 < healW || pbH + 8 < healH))
                : (realPixW >= minHealPixW && realPixH >= minHealPixH
                    && (pbW > realPixW + 8 || pbH > realPixH + 8));
            if (needsHeal && (healW != pbW || healH != pbH)) {
                uint64_t nowNs = id_monotonic_ns();
                uint64_t prevHeal = atomic_load_explicit(&_lastScaleHealNs, memory_order_relaxed);
                if (nowNs - prevHeal > 3000000000ULL
                    && atomic_compare_exchange_strong_explicit(&_lastScaleHealNs, &prevHeal, nowNs, memory_order_acq_rel, memory_order_relaxed)) {
                    if (self.windowID != 0) {
                        double clampedSf = scScaleFactor > 2.0 ? 2.0 : (scScaleFactor < 1.0 ? 1.0 : scScaleFactor);
                        self.lastWindowScaleFactor = clampedSf;
                    }
                    id_diag_log("sc_padding_heal", @"displayID=%u windowID=%u pb=%ux%u realPix=%ux%u scale=%.2f -> heal=%ux%u", self.displayID, self.windowID, pbW, pbH, realPixW, realPixH, healScale, healW, healH);
                    [self scheduleCaptureRestartAfterMs:80 targetW:healW targetH:healH attempt:0];
                    return;
                }
            }
        }
        // Self-heal if macOS WindowServer defaulted the virtual display onto a non-integer or 1x mode
        // (e.g. 800x1066 instead of 768x1024@2x in portrait) after SCStream started.
        if (firstPb && self.virtualDisplay && self.hiDPI >= 2) {
            uint32_t reqW = self.requestedLogicalW;
            uint32_t reqH = self.requestedLogicalH;
            uint32_t bw = effLogW;
            uint32_t bh = effLogH;
            BOOL scaleTooLow = (scScaleFactor > 0.0 && scScaleFactor < 1.5);
            BOOL boundsMismatch = (bw >= 320 && bh >= 240 && reqW >= 320 && reqH >= 240 && (bw != reqW || bh != reqH));
            if (scaleTooLow || boundsMismatch) {
                uint64_t nowNs = id_monotonic_ns();
                uint64_t prevHeal = atomic_load_explicit(&_lastScaleHealNs, memory_order_relaxed);
                if (nowNs - prevHeal > 5000000000ULL
                    && atomic_compare_exchange_strong_explicit(&_lastScaleHealNs, &prevHeal, nowNs, memory_order_acq_rel, memory_order_relaxed)) {
                    id_diag_log("vd_scale_mismatch", @"displayID=%u req=%ux%u bounds=%ux%u scaleFactor=%.2f -> reasserting HiDPI", self.displayID, reqW, reqH, bw, bh, scScaleFactor);
                    __weak typeof(self) weakSelf = self;
                    dispatch_async(self.lifecycleQueue, ^{
                        IDCaptureController *strongSelf = weakSelf;
                        if (!strongSelf
                            || atomic_load_explicit(&strongSelf->_stopped, memory_order_acquire)
                            || atomic_load_explicit(&strongSelf->_sleeping, memory_order_acquire)
                            || atomic_load_explicit(&strongSelf->_paused, memory_order_acquire)) {
                            return;
                        }
                        if (strongSelf.virtualDisplay && [strongSelf.virtualDisplay selectMatchingCGDisplayModeLogicalW:reqW logicalH:reqH]) {
                            [strongSelf scheduleCaptureRestartAfterMs:120 targetW:0 targetH:0 attempt:0];
                        }
                    });
                }
            }
        }
    }
    uint32_t encMinW = self.windowID != 0 ? 128u : 320u;
    uint32_t encMinH = self.windowID != 0 ? 96u : 240u;
    if (pbW >= encMinW && pbH >= encMinH && (pbW != self.encWidth || pbH != self.encHeight || !self.vtSession)) {
        if (![self createEncoderWidth:pbW height:pbH]) {
            [self scheduleCaptureRestartAfterMs:1000 targetW:pbW targetH:pbH attempt:1];
            return;
        }
    }

    [self encodePixelBuffer:pb];
}

- (BOOL)reconfigureWidth:(uint32_t)w height:(uint32_t)h fps:(uint32_t)fps bitrateMbps:(uint32_t)bitrateMbps hiDPI:(uint32_t)hiDPI maxPixelEdge:(uint32_t)maxPixelEdge {
    w &= ~1u;
    h &= ~1u;
    if (w < 320 || h < 240) return NO;
    if (atomic_load_explicit(&_stopped, memory_order_acquire)) return NO;

    // Fast path: when logical resolution & HiDPI scale are unchanged and the virtual display is
    // already online, update FPS/bitrate/maxPixelEdge in-place without mutating or recreating
    // CGVirtualDisplay (eliminates unnecessary displayID churn and desktop flicker).
    __block BOOL sameGeometryAndOnline = NO;
    __block uint32_t curHiDPI = self.hiDPI;
    dispatch_sync(self.queue, ^{
        if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
        uint32_t normHiDPI = hiDPI >= 2 ? 2 : (hiDPI == 1 ? 1 : self.hiDPI);
        curHiDPI = normHiDPI;
        if (self.virtualDisplay != nil
            && self.displayID != kCGNullDirectDisplay
            && CGDisplayIsOnline(self.displayID)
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

    uint64_t myGen = atomic_fetch_add_explicit(&_generation, 1, memory_order_acq_rel) + 1;
    __block BOOL ok = NO;
    dispatch_sync(self.lifecycleQueue, ^{
        @autoreleasepool {
            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;

            // Stop the old SCStream before mutating CGVirtualDisplay mode/HiDPI, then rebuild
            // SCContentFilter + SCStream afterwards so macOS HiDPI scale changes never clip to 1/4.
            [self stopScreenCaptureKitLocked];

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

                if (self.virtualDisplay) {
                    self.virtualDisplay.hiDPI = self.hiDPI;
                    if (orientationChanged) {
                        // Recreate immediately on portrait<->landscape flips so CGVirtualDisplayDescriptor's
                        // physical `sizeInMillimeters` matches the new orientation cleanly (avoids WindowServer
                        // defaulting portrait displays to non-integer 800x1066 scaled modes).
                        id_diag_log("vd_reconfigure_orientation_recreate", @"req=%ux%u hiDPI=%u", w, h, self.hiDPI);
                        [self ensureVirtualDisplayOnlineForceRecreate:YES];
                    } else {
                        [self.virtualDisplay applyWidth:w height:h];
                        // Wait up to 640ms for WindowServer to commit the EXACT new pixel & logical dimensions.
                        // Re-select CGDisplayMode during polling (falling back to child helper when in-process
                        // CGDisplayCopyAllDisplayModes returns NULL), and verify both mode & bounds.
                        uint32_t expectedW = (w * self.hiDPI) & ~1u;
                        uint32_t expectedH = (h * self.hiDPI) & ~1u;
                        BOOL matchedMode = NO;
                        BOOL modeSelected = self.virtualDisplay.lastModeMatchedExact;
                        for (int attempt = 0; attempt < 16; attempt++) {
                            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&self->_generation, memory_order_acquire) != myGen) {
                                return;
                            }
                            if (!modeSelected && (attempt == 0 || attempt == 2 || attempt == 5 || attempt == 9 || attempt == 13)) {
                                modeSelected = [self.virtualDisplay selectMatchingCGDisplayModeLogicalW:w logicalH:h];
                            }
                            usleep(40000);
                            uint32_t mlw = 0, mlh = 0, mpw = 0, mph = 0;
                            [self queryDisplayLogicalWidth:&mlw logicalHeight:&mlh pixelWidth:&mpw pixelHeight:&mph];
                            CGRect curBounds = CGDisplayBounds(self.displayID);
                            uint32_t bw = (uint32_t)llround(curBounds.size.width);
                            uint32_t bh = (uint32_t)llround(curBounds.size.height);
                            if ((mlw == w && mlh == h && mpw == expectedW && mph == expectedH)
                                || (modeSelected && bw == w && bh == h)) {
                                matchedMode = YES;
                                break;
                            }
                        }
                        if (!matchedMode && !atomic_load_explicit(&self->_stopped, memory_order_acquire)) {
                            id_diag_log("vd_reconfigure_fallback_recreate", @"req=%ux%u hiDPI=%u expectedPix=%ux%u", w, h, self.hiDPI, expectedW, expectedH);
                            [self ensureVirtualDisplayOnlineForceRecreate:YES];
                        }
                    }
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

            if (atomic_load_explicit(&self->_paused, memory_order_acquire)) {
                // Keep SCStream stopped while paused; new encoder & virtual display mode will take
                // effect cleanly when `id_macos_capture_set_paused(0)` resumes capture.
                ok = encOk;
            } else {
                if (encOk
                    && !atomic_load_explicit(&self->_stopped, memory_order_acquire)
                    && !atomic_load_explicit(&self->_sleeping, memory_order_acquire)
                    && atomic_load_explicit(&self->_generation, memory_order_acquire) == myGen) {
                    ok = [self startScreenCaptureKitLockedWithWidth:pixW height:pixH];
                }
                if (!ok
                    && !atomic_load_explicit(&self->_stopped, memory_order_acquire)
                    && !atomic_load_explicit(&self->_sleeping, memory_order_acquire)
                    && atomic_load_explicit(&self->_generation, memory_order_acquire) == myGen) {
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

// Lightweight ABR fast-path: dynamically updates bitrate/QP in-place (zero flicker) or scales
// SCStream capture pixel dimensions & FPS via `updateConfiguration:` WITHOUT touching CGVirtualDisplay!
- (BOOL)updateStreamFps:(uint32_t)fps bitrateMbps:(uint32_t)bitrateMbps maxPixelEdge:(uint32_t)maxPixelEdge {
    if (atomic_load_explicit(&_stopped, memory_order_acquire)
        || atomic_load_explicit(&_sleeping, memory_order_acquire)) {
        return NO;
    }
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
        effFps = self.fps > 0 ? self.fps : 30;
        effMaxEdge = self.maxPixelEdge;

        uint32_t minW = self.windowID != 0 ? 128u : 320u;
        uint32_t minH = self.windowID != 0 ? 96u : 240u;
        uint32_t logW = self.requestedLogicalW >= minW ? self.requestedLogicalW : (self.windowID != 0 ? 640u : 1024u);
        uint32_t logH = self.requestedLogicalH >= minH ? self.requestedLogicalH : (self.windowID != 0 ? 480u : 768u);
        [self computeCapturePixelWidth:&newPixW height:&newPixH logicalWidth:logW logicalHeight:logH];
        uint32_t scFps = atomic_load_explicit(&self->_scConfiguredFps, memory_order_acquire);
        // Only reconfigure SCStream when pixel dimensions change or target FPS exceeds SCStream's
        // configured capture rate; lower FPS (unfocused focus-halving / ABR step-down) is paced
        // cleanly before VTCompressionSession with zero SCStream stall.
        needStreamUpdate = (newPixW != prevEncW || newPixH != prevEncH || (scFps > 0 && effFps > scFps));
        // Apply bitrate/QP immediately on existing encoder so even before SCStream switches, bitrate drops cleanly.
        [self applyMotionEncoderBitratePropsLocked];
    });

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
        dispatch_sync(self.queue, ^{
            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
            self.fps = savedPrevFps;
            self.bitrateMbps = savedPrevBitrate;
            self.maxPixelEdge = savedPrevMaxEdge;
            [self applyMotionEncoderBitratePropsLocked];
        });
        return NO;
    }

    __block BOOL ok = YES;
    if (@available(macOS 12.3, *)) {
        dispatch_sync(self.lifecycleQueue, ^{
            @autoreleasepool {
                if (atomic_load_explicit(&self->_stopped, memory_order_acquire)
                    || atomic_load_explicit(&self->_sleeping, memory_order_acquire)) {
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
                    double winScale = id_window_effective_scale(self.lastWindowScaleFactor, cachedScFrame, self.hiDPI);
                    uint32_t lw = cachedScFrame.size.width >= 64.0 ? (((uint32_t)llround(cachedScFrame.size.width)) & ~1u) : self.lastWindowLogW;
                    uint32_t lh = cachedScFrame.size.height >= 64.0 ? (((uint32_t)llround(cachedScFrame.size.height)) & ~1u) : self.lastWindowLogH;
                    id_compute_window_capture_pixels(&cfgW, &cfgH, lw, lh, winScale, effMaxEdge);
                } else {
                    fit_capture_to_sc_frame(&cfgW, &cfgH, cachedScFrame, self.hiDPI, effMaxEdge);
                }

                SCStreamConfiguration *cfg = [SCStreamConfiguration new];
                cfg.width = cfgW;
                cfg.height = cfgH;
                cfg.scalesToFit = YES;
                if (curTier == 0) {
                    id_configure_sc_capture_resolution(cfg, self.windowID != 0, cfgW, cfgH, cachedScFrame);
                    cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
                    cfg.colorSpaceName = kCGColorSpaceSRGB;
                    cfg.colorMatrix = kCVImageBufferYCbCrMatrix_ITU_R_709_2;
                } else {
                    cfg.pixelFormat = kCVPixelFormatType_32BGRA;
                }
                cfg.minimumFrameInterval = id_sc_min_frame_interval(effFps);
                cfg.queueDepth = 4;
                cfg.showsCursor = atomic_load_explicit(&self->_atomicShowCursor, memory_order_acquire);

                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block NSError *updErr = nil;
                [self.scStream updateConfiguration:cfg completionHandler:^(NSError * _Nullable error) {
                    updErr = error;
                    dispatch_semaphore_signal(sem);
                }];
                long waitRes = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
                if (waitRes != 0 || updErr != nil) {
                    id_diag_log("abr_sc_update_err", @"timeout=%d err=%@", waitRes != 0 ? 1 : 0, updErr ? updErr.localizedDescription : @"none");
                    ok = NO;
                    [self scheduleCaptureRestartAfterMs:200 targetW:newPixW targetH:newPixH attempt:0];
                } else {
                    atomic_store_explicit(&self->_scConfiguredFps, effFps, memory_order_release);
                }
            }
        });
    }
    if (!ok) {
        // Roll back cached stream parameters so caller retries do not short-circuit `needStreamUpdate == NO`.
        dispatch_sync(self.queue, ^{
            if (atomic_load_explicit(&self->_stopped, memory_order_acquire)) return;
            self.fps = savedPrevFps;
            self.bitrateMbps = savedPrevBitrate;
            self.maxPixelEdge = savedPrevMaxEdge;
            [self applyMotionEncoderBitratePropsLocked];
        });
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

    if (self.sleepAssertionID != 0) {
        IOPMAssertionRelease(self.sleepAssertionID);
        self.sleepAssertionID = 0;
    }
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
        for (IDCaptureController *ctrl in snapshot) {
            __weak IDCaptureController *weakCtrl = ctrl;
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC),
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
                ^{
                    @autoreleasepool {
                        IDCaptureController *strongCtrl = weakCtrl;
                        if (!strongCtrl
                            || !strongCtrl.virtualDisplay
                            || !strongCtrl.lifecycleQueue
                            || atomic_load_explicit(&strongCtrl->_stopped, memory_order_acquire)
                            || atomic_load_explicit(&strongCtrl->_sleeping, memory_order_acquire)) {
                            return;
                        }
                        dispatch_async(strongCtrl.lifecycleQueue, ^{
                            if (atomic_load_explicit(&strongCtrl->_stopped, memory_order_acquire)
                                || atomic_load_explicit(&strongCtrl->_sleeping, memory_order_acquire)
                                || !strongCtrl.virtualDisplay) {
                                return;
                            }
                            uint32_t wantLogW = strongCtrl.requestedLogicalW;
                            uint32_t wantLogH = strongCtrl.requestedLogicalH;
                            if (wantLogW < 320 || wantLogH < 240) return;
                            uint32_t wantPixW = (wantLogW * (strongCtrl.hiDPI >= 2 ? 2 : 1)) & ~1u;
                            uint32_t wantPixH = (wantLogH * (strongCtrl.hiDPI >= 2 ? 2 : 1)) & ~1u;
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
                        });
                    }
                }
            );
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
        if (window_id != 0) {
            use_virtual_display = 0;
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

        if (use_virtual_display) {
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
            if (vd && vd.displayID != kCGNullDirectDisplay) {
                ctrl.virtualDisplay = vd;
                ctrl.displayID = vd.displayID;
                atomic_store_explicit(&ctrl->_atomicDisplayID, (uint32_t)vd.displayID, memory_order_release);
                // Wait up to 800ms for WindowServer to leave the initial 1x1 placeholder mode
                // (especially on Intel x86_64 macOS) and commit the requested virtual display mode.
                uint32_t expectedW = (width * ctrl.hiDPI) & ~1u;
                uint32_t expectedH = (height * ctrl.hiDPI) & ~1u;
                BOOL modeSelected = vd.lastModeMatchedExact;
                for (int attempt = 0; attempt < 20; attempt++) {
                    if (!modeSelected && (attempt == 1 || attempt == 7)) {
                        modeSelected = [vd selectMatchingCGDisplayModeLogicalW:width logicalH:height];
                    }
                    usleep(40000);
                    uint32_t mlw = 0, mlh = 0, mpw = 0, mph = 0;
                    [ctrl queryDisplayLogicalWidth:&mlw logicalHeight:&mlh pixelWidth:&mpw pixelHeight:&mph];
                    CGRect curBounds = CGDisplayBounds(ctrl.displayID);
                    uint32_t bw = (uint32_t)llround(curBounds.size.width);
                    uint32_t bh = (uint32_t)llround(curBounds.size.height);
                    if ((mlw == width && mlh == height && mpw == expectedW && mph == expectedH)
                        || (modeSelected && bw == width && bh == height)) {
                        break;
                    }
                }
            } else {
                // Never silently fall back to CGMainDisplayID() when a virtual display was requested:
                // that would leak the primary Mac desktop to Web/iPad viewers instead of failing cleanly.
                id_diag_log("vd_create_failed", @"name=%@ req=%ux%u hidpi=%u", name, width, height, ctrl.hiDPI);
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

        IOPMAssertionID assertionID = 0;
        if (IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleDisplaySleep,
                kIOPMAssertionLevelOn,
                CFSTR("idis active extended display session"),
                &assertionID) == kIOReturnSuccess) {
            ctrl.sleepAssertionID = assertionID;
        }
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

int32_t id_macos_activate_window(uint32_t window_id) {
    @autoreleasepool {
        if (window_id == 0) return -1;
        NSDictionary *info = id_copy_window_info_by_id(window_id);
        if (!info) return -1;
        NSNumber *pidNum = info[(id)kCGWindowOwnerPID];
        pid_t pid = pidNum ? (pid_t)pidNum.intValue : 0;
        if (pid <= 0) return -1;
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        if (!app) return -1;
        [app unhide];
        // NSApplicationActivateAllWindows | NSApplicationActivateIgnoringOtherApps (1 | 2 = 3)
        // brings the app out of Stage Manager / background Spaces cleanly across macOS 12–15+.
        [app activateWithOptions:(NSApplicationActivationOptions)(1u | 2u)];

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
                            CFTypeRef szRef = NULL;
                            CGSize axSize = CGSizeZero;
                            if (AXUIElementCopyAttributeValue(wElem, kAXSizeAttribute, &szRef) == kAXErrorSuccess && szRef) {
                                if (CFGetTypeID(szRef) == AXValueGetTypeID()) {
                                    AXValueGetValue((AXValueRef)szRef, kAXValueTypeCGSize, &axSize);
                                }
                                CFRelease(szRef);
                            }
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
                        AXUIElementSetAttributeValue(bestWin, kAXMainAttribute, kCFBooleanTrue);
                        AXUIElementSetAttributeValue(appElem, kAXFocusedWindowAttribute, bestWin);
                        AXUIElementPerformAction(bestWin, kAXRaiseAction);
                    }
                }
                if (winsRef) CFRelease(winsRef);
                CFRelease(appElem);
            }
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
                if (ctrl.sleepAssertionID == 0) {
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

int32_t id_macos_capture_set_low_power(void *handle, int32_t enabled) {
    @autoreleasepool {
        if (!handle) return -1;
        IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
        BOOL wantLp = (enabled != 0);
        atomic_store_explicit(&ctrl->_lowPower, wantLp, memory_order_release);
        if (ctrl.queue) {
            dispatch_async(ctrl.queue, ^{
                if (atomic_load_explicit(&ctrl->_stopped, memory_order_acquire)) return;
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

// ============================================================================
// Sidecar-style iPad Touch (hide global cursor during iPad touch; restore to
// previous screen & position immediately when physical Mac mouse/trackpad moves)
// ============================================================================

static const int64_t kIDInjectedEventMagic = 0x49444953544F5543LL; // "IDISTOUC"
static os_unfair_lock gSidecarLock = OS_UNFAIR_LOCK_INIT;
static pthread_mutex_t gSidecarLifecycleMu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic BOOL gSidecarEnabled = NO;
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
static CGPoint gSidecarSavedOrigin = {0.0, 0.0};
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
                atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
                id_sidecar_hide_cursor_locked();
                CGWarpMouseCursorPosition(origin);
                CGAssociateMouseAndMouseCursorPosition(true);
                id_sidecar_hide_cursor_locked();
                gSidecarParkedAtOrigin = YES;
                id_sidecar_arm_warp_suppress(45);
                atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
            }
            os_unfair_lock_unlock(&gSidecarLock);
        }
    );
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
        os_unfair_lock_lock(&gSidecarLock);
        CFMachPortRef tap = gSidecarEventTap;
        if (tap) {
            CFRetain(tap);
        }
        BOOL wasActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
        gSidecarButtonDown = NO;
        gSidecarParkedAtOrigin = NO;
        gSidecarTouchGen++;
        gSidecarRestoreGuardUntilNs = 0;
        id_sidecar_show_cursor_locked();
        os_unfair_lock_unlock(&gSidecarLock);
        if (tap) {
            CGEventTapEnable(tap, true);
            CFRelease(tap);
        }
        id_diag_log("sidecar_tap_reenabled", @"type=%u was_active=%d", (unsigned)type, wasActive ? 1 : 0);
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

    // Suppress brief post-warp WindowServer async cross-display / Space-switch mouse-moved echoes
    // (small delta < 18px within 45ms of a synthetic warp), while letting real physical mouse
    // sweeps break out immediately.
    if (active && type == kCGEventMouseMoved) {
        uint64_t suppressUntil = atomic_load_explicit(&gSidecarWarpSuppressUntilNs, memory_order_acquire);
        if (suppressUntil != 0 && id_monotonic_ns() <= suppressUntil) {
            if ((fabs(dx) + fabs(dy)) < 18.0) {
                return event;
            }
        }
    }

    if (!active) {
        // Post-restore guard (80ms): if physical mouse moved before the silent park-back completed,
        // queued HID trackpad/mouse events already carrying stale iPad coordinates must not pull
        // the cursor back onto the iPad display.
        if (type == kCGEventMouseMoved) {
            uint64_t nowNs = id_monotonic_ns();
            os_unfair_lock_lock(&gSidecarLock);
            if (gSidecarRestoreGuardUntilNs != 0) {
                if (nowNs <= gSidecarRestoreGuardUntilNs) {
                    CGPoint evLoc = CGEventGetLocation(event);
                    double dist = fabs(evLoc.x - gSidecarRestoreOrigin.x) + fabs(evLoc.y - gSidecarRestoreOrigin.y);
                    double deltaMag = fabs(dx) + fabs(dy);
                    if (dist > 120.0 && deltaMag < 80.0) {
                        gSidecarRestoreOrigin = CGPointMake(
                            gSidecarRestoreOrigin.x + dx,
                            gSidecarRestoreOrigin.y + dy
                        );
                        CGPoint clamped = gSidecarRestoreOrigin;
                        CGWarpMouseCursorPosition(clamped);
                        CGEventSetLocation(event, clamped);
                    } else {
                        gSidecarRestoreOrigin = evLoc;
                    }
                } else {
                    gSidecarRestoreGuardUntilNs = 0;
                }
            }
            os_unfair_lock_unlock(&gSidecarLock);
        }
        return event;
    }

    if (type == kCGEventMouseMoved) {
        // Ignore zero-delta synthetic mouse-moved echoes triggered by CGWarpMouseCursorPosition.
        if (fabs(dx) < 0.001 && fabs(dy) < 0.001) {
            return event;
        }
    }

    uint64_t nowNs = id_monotonic_ns();
    os_unfair_lock_lock(&gSidecarLock);
    BOOL stillActive = atomic_exchange_explicit(&gSidecarActive, NO, memory_order_acq_rel);
    CGPoint origin = gSidecarSavedOrigin;
    BOOL parked = gSidecarParkedAtOrigin;
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarTouchGen++;
    if (stillActive) {
        if (!parked) {
            CGPoint restored = origin;
            if (type == kCGEventMouseMoved ||
                type == kCGEventLeftMouseDragged ||
                type == kCGEventRightMouseDragged ||
                type == kCGEventOtherMouseDragged) {
                restored = CGPointMake(origin.x + dx, origin.y + dy);
            }
            gSidecarRestoreOrigin = restored;
            gSidecarRestoreGuardUntilNs = nowNs + (80ULL * NSEC_PER_MSEC);
            CGWarpMouseCursorPosition(restored);
            CGAssociateMouseAndMouseCursorPosition(true);
            CGEventSetLocation(event, restored);
        } else {
            // Cursor is already parked at Mac origin; let the physical move proceed naturally
            // without warping, and arm a brief guard only if the event still carried a stale point.
            CGPoint evLoc = CGEventGetLocation(event);
            double dist = fabs(evLoc.x - origin.x) + fabs(evLoc.y - origin.y);
            if (dist > 120.0) {
                CGPoint restored = CGPointMake(origin.x + dx, origin.y + dy);
                gSidecarRestoreOrigin = restored;
                gSidecarRestoreGuardUntilNs = nowNs + (80ULL * NSEC_PER_MSEC);
                CGWarpMouseCursorPosition(restored);
                CGAssociateMouseAndMouseCursorPosition(true);
                CGEventSetLocation(event, restored);
            } else {
                gSidecarRestoreGuardUntilNs = 0;
            }
        }
        id_sidecar_show_cursor_locked();
    } else {
        id_sidecar_show_cursor_locked();
    }
    os_unfair_lock_unlock(&gSidecarLock);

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
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    atomic_store_explicit(&gSidecarWarpSuppressUntilNs, 0, memory_order_release);
    if (wasActive) {
        CGWarpMouseCursorPosition(origin);
        CGAssociateMouseAndMouseCursorPosition(true);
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
        (void)id_sidecar_ensure_tap_started();
    } else {
        id_macos_restore_sidecar_cursor();
        id_sidecar_stop_tap();
    }
}

static void id_sidecar_clear_for_non_sidecar_input(void) {
    os_unfair_lock_lock(&gSidecarLock);
    atomic_store_explicit(&gSidecarActive, NO, memory_order_release);
    gSidecarButtonDown = NO;
    gSidecarParkedAtOrigin = NO;
    gSidecarTouchGen++;
    gSidecarRestoreGuardUntilNs = 0;
    id_sidecar_show_cursor_locked();
    os_unfair_lock_unlock(&gSidecarLock);
}

static uint64_t id_sidecar_begin_touch_if_needed(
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
    os_unfair_lock_lock(&gSidecarLock);
    gSidecarRestoreGuardUntilNs = 0;
    if (!atomic_load_explicit(&gSidecarActive, memory_order_acquire)) {
        if (hasCur) {
            gSidecarSavedOrigin = curLoc;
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
    gSidecarTouchGen++;
    CGWarpMouseCursorPosition(origin);
    CGAssociateMouseAndMouseCursorPosition(true);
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
        touchGen = id_sidecar_begin_touch_if_needed(NO, &fallbackRestore, NULL);
    } else {
        id_sidecar_clear_for_non_sidecar_input();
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
    if (useSidecar && !fallbackRestore) {
        id_sidecar_arm_warp_suppress(45);
    }
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
    // Give WindowServer a brief moment to register the pointer on this display before hotkey injection.
    usleep(15000);
    if (useSidecar && !fallbackRestore) {
        id_sidecar_schedule_park_at_origin(touchGen, 100);
    }
    return fallbackRestore ? 1 : 0;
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
        return;
    }
    double maxX = (video_w > 0) ? (double)video_w : bounds.size.width;
    double maxY = (video_h > 0) ? (double)video_h : bounds.size.height;
    double cx = x < 0.0 ? 0.0 : (x > maxX ? maxX : x);
    double cy = y < 0.0 ? 0.0 : (y > maxY ? maxY : y);
    double scaleX = (video_w > 0) ? (bounds.size.width / (double)video_w) : 1.0;
    double scaleY = (video_h > 0) ? (bounds.size.height / (double)video_h) : 1.0;
    double localX = cx * scaleX;
    double localY = cy * scaleY;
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

    // Hover pointer move (`kind == 6`, used by Web remote control).
    if (kind == 6) {
        id_sidecar_clear_for_non_sidecar_input();
        id_warp_cursor_to_display(targetDisplay, localPt, pt, usedFallback);
        CGEventRef move = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, pt, kCGMouseButtonLeft);
        if (move) {
            id_tag_injected_event(move);
            CGEventPost(kCGSessionEventTap, move);
            CFRelease(move);
        }
        return;
    }

    if (kind == 1 && atomic_load_explicit(&ctrl->_suppressRightClickTail, memory_order_acquire)) {
        return;
    }
    if ((kind == 2 || kind == 3) && atomic_exchange_explicit(&ctrl->_suppressRightClickTail, NO, memory_order_acq_rel)) {
        return;
    }

    BOOL useSidecar = (sidecar_touch != 0);
    BOOL fallbackRestore = NO;
    CGPoint fallbackOrigin = CGPointZero;
    BOOL touchButtonDown = (kind == 0 || kind == 1 || kind == 5);
    uint64_t touchGen = 0;
    if (useSidecar) {
        touchGen = id_sidecar_begin_touch_if_needed(touchButtonDown, &fallbackRestore, &fallbackOrigin);
    } else {
        id_sidecar_clear_for_non_sidecar_input();
    }

    // Right-click fires down+up immediately on Began (`kind == 4`). Suppress both micro-drags
    // (`kind == 1`) and the trailing release (`kind == 2`) until the finger lifts so the context
    // menu is never disturbed or dismissed.
    if (kind == 4) {
        atomic_store_explicit(&ctrl->_suppressRightClickTail, YES, memory_order_release);
        atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
        id_warp_cursor_to_display(targetDisplay, localPt, pt, usedFallback);
        if (!useSidecar) {
            CGEventRef move = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, pt, kCGMouseButtonLeft);
            if (move) {
                id_tag_injected_event(move);
                CGEventPost(kCGSessionEventTap, move);
                CFRelease(move);
            }
        }
        CGEventRef down = CGEventCreateMouseEvent(NULL, kCGEventRightMouseDown, pt, kCGMouseButtonRight);
        CGEventRef up = CGEventCreateMouseEvent(NULL, kCGEventRightMouseUp, pt, kCGMouseButtonRight);
        if (down) {
            id_tag_injected_event(down);
            CGEventPost(kCGSessionEventTap, down);
            CFRelease(down);
        }
        if (up) {
            id_tag_injected_event(up);
            CGEventPost(kCGSessionEventTap, up);
            CFRelease(up);
        }
        if (useSidecar && !fallbackRestore) {
            id_sidecar_arm_warp_suppress(45);
        }
        atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
        id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
        if (useSidecar && !fallbackRestore) {
            id_sidecar_schedule_park_at_origin(touchGen, 45);
        }
        id_sidecar_finish_fallback_restore(fallbackRestore, fallbackOrigin);
        return;
    }
    if (kind == 0 || kind == 5) {
        atomic_store_explicit(&ctrl->_suppressRightClickTail, NO, memory_order_release);
    }

    // Warp cursor onto target display before mouse-down (`kind == 0` / `5`) so WindowServer never
    // clamps clicks onto the primary Mac display. For drags (`kind == 1`), warp position only
    // without inserting a stray `kCGEventMouseMoved` that would break AppKit drag sessions.
    // Under Sidecar touch, skip synthetic `kCGEventMouseMoved` so WindowServer does not unhide the cursor.
    atomic_store_explicit(&gSidecarInTouchInjection, YES, memory_order_release);
    if (kind == 0 || kind == 5) {
        id_warp_cursor_to_display(targetDisplay, localPt, pt, usedFallback);
        if (!useSidecar) {
            CGEventRef move = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, pt, kCGMouseButtonLeft);
            if (move) {
                id_tag_injected_event(move);
                CGEventPost(kCGSessionEventTap, move);
                CFRelease(move);
            }
        }
    } else if (kind == 1) {
        CGEventRef curEv = CGEventCreate(NULL);
        if (curEv) {
            CGPoint curLoc = CGEventGetLocation(curEv);
            CFRelease(curEv);
            if (!CGRectContainsPoint(bounds, curLoc)) {
                id_warp_cursor_to_display(targetDisplay, localPt, pt, usedFallback);
            }
        }
    }

    // Exact 2-click sequence for double-tap:
    // Tap 1: kind=0 (Down clickState=1) -> kind=2 (Up clickState=1)
    // Tap 2: kind=5 (Down clickState=2) -> kind=3 (Up clickState=2)
    CGEventType evType = kCGEventLeftMouseDown;
    int64_t clickState = 1;
    if (kind == 1) {
        evType = kCGEventLeftMouseDragged;
    } else if (kind == 2) {
        evType = kCGEventLeftMouseUp;
    } else if (kind == 5) {
        evType = kCGEventLeftMouseDown;
        clickState = 2;
    } else if (kind == 3) {
        evType = kCGEventLeftMouseUp;
        clickState = 2;
    }

    CGEventRef ev = CGEventCreateMouseEvent(NULL, evType, pt, kCGMouseButtonLeft);
    if (ev) {
        id_tag_injected_event(ev);
        if (kind == 0 || kind == 2 || kind == 3 || kind == 5) {
            CGEventSetIntegerValueField(ev, kCGMouseEventClickState, clickState);
        }
        CGEventPost(kCGSessionEventTap, ev);
        CFRelease(ev);
    }
    if (useSidecar && !fallbackRestore) {
        id_sidecar_arm_warp_suppress(45);
    }
    atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
    id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
    if (useSidecar && !fallbackRestore && (kind == 2 || kind == 3)) {
        id_sidecar_schedule_park_at_origin(touchGen, 45);
    }
    if (fallbackRestore && (kind == 2 || kind == 3)) {
        id_sidecar_finish_fallback_restore(YES, fallbackOrigin);
    }
}

void id_macos_inject_scroll(void *handle, double dx, double dy, int32_t sidecar_touch) {
    if (!handle || !isfinite(dx) || !isfinite(dy)) {
        return;
    }
    BOOL useSidecar = (sidecar_touch != 0);
    BOOL fallbackRestore = NO;
    CGPoint fallbackOrigin = CGPointZero;
    uint64_t touchGen = 0;
    if (useSidecar) {
        touchGen = id_sidecar_begin_touch_if_needed(NO, &fallbackRestore, &fallbackOrigin);
    } else {
        id_sidecar_clear_for_non_sidecar_input();
    }

    IDCaptureController *ctrl = (__bridge IDCaptureController *)handle;
    uint32_t display_id = atomic_load_explicit(&ctrl->_atomicDisplayID, memory_order_acquire);
    CGDirectDisplayID targetDisplay = (display_id != 0) ? display_id : CGMainDisplayID();
    BOOL usedFallback = NO;
    CGRect bounds = id_resolve_display_bounds(ctrl, targetDisplay, &usedFallback);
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
                CGEventRef move = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, pt, kCGMouseButtonLeft);
                if (move) {
                    id_tag_injected_event(move);
                    CGEventPost(kCGSessionEventTap, move);
                    CFRelease(move);
                }
            }
        }
    }
    ctrl->_scrollRemX += dx;
    ctrl->_scrollRemY += dy;
    int32_t ix = (int32_t)llround(ctrl->_scrollRemX);
    int32_t iy = (int32_t)llround(ctrl->_scrollRemY);
    if (ix == 0 && iy == 0) {
        atomic_store_explicit(&gSidecarInTouchInjection, NO, memory_order_release);
        id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
        if (useSidecar && !fallbackRestore) {
            id_sidecar_schedule_park_at_origin(touchGen, 120);
        }
        id_sidecar_finish_fallback_restore(fallbackRestore, fallbackOrigin);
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
    id_sidecar_reassert_hidden_after_post(useSidecar, fallbackRestore);
    if (useSidecar && !fallbackRestore) {
        id_sidecar_schedule_park_at_origin(touchGen, 120);
    }
    id_sidecar_finish_fallback_restore(fallbackRestore, fallbackOrigin);
}

static CGEventFlags id_mods_to_cg_flags(uint8_t mods) {
    CGEventFlags f = 0;
    if (mods & (1u << 0)) f |= kCGEventFlagMaskShift;
    if (mods & (1u << 1)) f |= kCGEventFlagMaskControl;
    if (mods & (1u << 2)) f |= kCGEventFlagMaskAlternate;
    if (mods & (1u << 3)) f |= kCGEventFlagMaskCommand;
    return f;
}

static int32_t id_ascii_to_ansi_keycode(uint16_t ch) {
    if (ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch - 'A' + 'a');
    switch (ch) {
        case 'a': return 0x00; case 's': return 0x01; case 'd': return 0x02; case 'f': return 0x03;
        case 'h': return 0x04; case 'g': return 0x05; case 'z': return 0x06; case 'x': return 0x07;
        case 'c': return 0x08; case 'v': return 0x09; case 'b': return 0x0B; case 'q': return 0x0C;
        case 'w': return 0x0D; case 'e': return 0x0E; case 'r': return 0x0F; case 'y': return 0x10;
        case 't': return 0x11; case '1': return 0x12; case '2': return 0x13; case '3': return 0x14;
        case '4': return 0x15; case '6': return 0x16; case '5': return 0x17; case '=': return 0x18;
        case '9': return 0x19; case '7': return 0x1A; case '-': return 0x1B; case '8': return 0x1C;
        case '0': return 0x1D; case ']': return 0x1E; case 'o': return 0x1F; case 'u': return 0x20;
        case '[': return 0x21; case 'i': return 0x22; case 'p': return 0x23; case 'l': return 0x25;
        case 'j': return 0x26; case '\'': return 0x27; case 'k': return 0x28; case ';': return 0x29;
        case '\\': return 0x2A; case ',': return 0x2B; case '/': return 0x2C; case 'n': return 0x2D;
        case 'm': return 0x2E; case '.': return 0x2F; case ' ': return 0x31; case '`': return 0x32;
        default: return -1;
    }
}

static CGEventFlags id_extra_flags_for_keycode(uint16_t key_code) {
    switch (key_code) {
        case 0x7B: // Left Arrow
        case 0x7C: // Right Arrow
        case 0x7D: // Down Arrow
        case 0x7E: // Up Arrow
            return kCGEventFlagMaskNumericPad | kCGEventFlagMaskSecondaryFn;
        case 0x73: // Home
        case 0x74: // PageUp
        case 0x75: // ForwardDelete
        case 0x77: // End
        case 0x79: // PageDown
        case 0x7A: case 0x78: case 0x63: case 0x76: // F1-F4
        case 0x60: case 0x61: case 0x62: case 0x64: // F5-F8
        case 0x65: case 0x6D: case 0x67: case 0x6F: // F9-F12
            return kCGEventFlagMaskSecondaryFn;
        default:
            return 0;
    }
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

int32_t id_macos_query_cursor(void *handle, uint32_t video_w, uint32_t video_h, uint32_t *out_x, uint32_t *out_y, int32_t *out_visible) {
    if (!handle) return 0;
    if (atomic_load_explicit(&gSidecarActive, memory_order_acquire) &&
        atomic_load_explicit(&gSidecarCursorHidden, memory_order_acquire)) {
        if (out_visible) *out_visible = 0;
        if (out_x) *out_x = 0;
        if (out_y) *out_y = 0;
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
    if (out_visible) *out_visible = inside ? 1 : 0;
    if (inside) {
        double scaleX = (video_w > 0 && bounds.size.width > 0.0) ? ((double)video_w / bounds.size.width) : 1.0;
        double scaleY = (video_h > 0 && bounds.size.height > 0.0) ? ((double)video_h / bounds.size.height) : 1.0;
        uint64_t packedHot = atomic_load_explicit(&ctrl->_cursorHotPacked, memory_order_acquire);
        double hotX = (double)(int32_t)(packedHot >> 32);
        double hotY = (double)(int32_t)(packedHot & 0xFFFFFFFFu);
        // Compensate for cursor hotspot (stored in rendered video-pixel PNG coordinates so the
        // scaled PNG's hotspot aligns 1:1 with the logical pointer position in video pixel space).
        double vx = (loc.x - bounds.origin.x) * scaleX - hotX;
        double vy = (loc.y - bounds.origin.y) * scaleY - hotY;
        if (out_x) *out_x = (uint32_t)MAX(0.0, vx);
        if (out_y) *out_y = (uint32_t)MAX(0.0, vy);
    } else {
        if (out_x) *out_x = 0;
        if (out_y) *out_y = 0;
    }
    return 1;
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
        NSCursor *cursor = [NSCursor currentSystemCursor];
        NSImage *img = cursor ? cursor.image : nil;
        if (!img) {
            cursor = [NSCursor arrowCursor];
            img = cursor ? cursor.image : nil;
        }
        if (!img) {
            id_diag_log("cursor_png_err", @"stage=no_image");
            return 0;
        }

        // Scale the cursor PNG from logical points into the active video pixel coordinate space
        // (`video_w / bounds.size.width`), because legacy clients draw `ChangeCursorImage` PNGs
        // 1:1 in video pixel space.
        // Without this scaling, 2x HiDPI (2048x1536) renders a 1x cursor at 50% size and ABR
        // resolution tier changes make the cursor shrink and grow erratically.
        double scaleX = 1.0;
        double scaleY = 1.0;
        CGRect bounds = CGRectZero;
        IDCaptureController *ctrl = handle ? (__bridge IDCaptureController *)handle : nil;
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
            id_diag_log("cursor_png_err", @"stage=no_cgimage pt=%.0fx%.0f target=%zux%zu", origW, origH, w, h);
            return 0;
        }

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        if (!cs) return 0;
        CGContextRef cgCtx = CGBitmapContextCreate(
            NULL,
            w,
            h,
            8,
            w * 4,
            cs,
            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big
        );
        CGColorSpaceRelease(cs);
        if (!cgCtx) return 0;

        CGContextSetInterpolationQuality(cgCtx, kCGInterpolationHigh);
        CGContextClearRect(cgCtx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h));
        CGContextDrawImage(cgCtx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h), srcImg);

        // Compute FNV-1a hash of (w, h, hotX, hotY, raw RGBA pixels) BEFORE expensive PNG zlib
        // compression so unchanged cursors skip PNG encoding ~99% of ticks.
        uint64_t computed_hash = 0;
        if (in_out_hash) {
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
            if (*in_out_hash == hv) {
                CGContextRelease(cgCtx);
                return 2;
            }
            computed_hash = hv;
        }

        CGImageRef scaledImg = CGBitmapContextCreateImage(cgCtx);
        CGContextRelease(cgCtx);
        if (!scaledImg) return 0;

        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:scaledImg];
        CGImageRelease(scaledImg);
        if (!rep) return 0;

        NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (!png || png.length == 0) return 0;
        uint8_t *buf = (uint8_t *)malloc(png.length);
        if (!buf) return 0;
        memcpy(buf, png.bytes, png.length);
        if (in_out_hash && computed_hash != 0) {
            *in_out_hash = computed_hash;
        }
        *out_ptr = buf;
        *out_len = png.length;
        return 1;
    }
}

int32_t id_macos_cursor_png(void *handle, uint32_t video_w, uint32_t video_h, uint8_t **out_ptr, size_t *out_len) {
    return id_macos_cursor_png_if_changed(handle, video_w, video_h, NULL, out_ptr, out_len) == 1 ? 1 : 0;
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

int32_t id_macos_display_screenshot_png(uint32_t display_id, uint8_t **out_ptr, size_t *out_len) {
    @autoreleasepool {
        if (!out_ptr || !out_len) return 0;
        *out_ptr = NULL;
        *out_len = 0;
        CGDirectDisplayID targetID = display_id != 0 ? (CGDirectDisplayID)display_id : CGMainDisplayID();
        // 1) Prefer macOS 14+ in-process ScreenCaptureKit SCScreenshotManager (works cleanly on
        //    physical & CGVirtualDisplay screens, including negative coordinates, with zero CLI quirks).
        if (@available(macOS 14.0, *)) {
            Class ssCls = NSClassFromString(@"SCScreenshotManager");
            if (ssCls != Nil && [ssCls respondsToSelector:@selector(captureImageWithFilter:configuration:completionHandler:)]) {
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
                if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC))) == 0 && matchedDisplay) {
                    SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:matchedDisplay excludingWindows:@[]];
                    SCStreamConfiguration *cfg = [SCStreamConfiguration new];
                    size_t pixW = (size_t)matchedDisplay.width;
                    size_t pixH = (size_t)matchedDisplay.height;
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
                    cfg.width = MAX((size_t)64, pixW);
                    cfg.height = MAX((size_t)64, pixH);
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
                    }
                    if (waitRc == 0 && capturedImg) {
                        int32_t ok = id_png_from_cgimage(capturedImg, out_ptr, out_len);
                        CGImageRelease(capturedImg);
                        if (ok != 0) return 1;
                    } else if (capturedImg) {
                        CGImageRelease(capturedImg);
                    }
                }
            }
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
// Hybrid Bluetooth Proximity Bridge (CoreBluetooth BLE passive primary +
// IOBluetooth Classic ACL short-lived range probe)
// ============================================================================

@interface IDBleCacheEntry : NSObject
@property (nonatomic, copy) NSString *uuid;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, assign) int32_t rssi;
@property (nonatomic, assign) uint64_t lastSeenMs;
@property (nonatomic, assign) BOOL isApple;
@end

@implementation IDBleCacheEntry
@end

@interface IDBluetoothBridge : NSObject <CBCentralManagerDelegate>
@property (nonatomic, strong, nullable) CBCentralManager *central;
@property (nonatomic, strong) dispatch_queue_t btQueue;
@property (nonatomic, strong) NSMutableDictionary<NSString *, IDBleCacheEntry *> *bleCache;
@property (nonatomic, assign) BOOL wantScan;
@property (nonatomic, assign) BOOL isScanning;
@end

static os_unfair_lock gBtLock = OS_UNFAIR_LOCK_INIT;
static IDBluetoothBridge *gBtBridge = nil;

static uint64_t id_bt_monotonic_ms(void) {
    return id_monotonic_ns() / NSEC_PER_MSEC;
}

@implementation IDBluetoothBridge

- (instancetype)init {
    self = [super init];
    if (self) {
        _btQueue = dispatch_queue_create("com.idis.bluetooth", DISPATCH_QUEUE_SERIAL);
        _bleCache = [NSMutableDictionary dictionaryWithCapacity:32];
        _wantScan = NO;
        _isScanning = NO;
        _central = [[CBCentralManager alloc]
            initWithDelegate:self
                       queue:_btQueue
                     options:@{ CBCentralManagerOptionShowPowerAlertKey: @NO }];
    }
    return self;
}

- (void)syncScanStateOnQueue {
    CBCentralManager *cm = self.central;
    if (!cm) return;
    if (self.wantScan && cm.state == CBManagerStatePoweredOn) {
        if (!self.isScanning) {
            [cm scanForPeripheralsWithServices:nil
                                       options:@{ CBCentralManagerScanOptionAllowDuplicatesKey: @YES }];
            self.isScanning = YES;
        }
    } else if (self.isScanning) {
        [cm stopScan];
        self.isScanning = NO;
    }
}

- (void)setScanningEnabled:(BOOL)enabled {
    dispatch_async(self.btQueue, ^{
        self.wantScan = enabled;
        [self syncScanStateOnQueue];
    });
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    (void)central;
    [self syncScanStateOnQueue];
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    (void)central;
    if (!peripheral || !RSSI) return;
    int32_t rssiVal = [RSSI intValue];
    // CoreBluetooth uses 127 when RSSI is unavailable.
    if (rssiVal == 127 || rssiVal > 0 || rssiVal < -120) return;

    NSString *uuid = peripheral.identifier.UUIDString;
    if (!uuid || uuid.length == 0) return;

    NSString *advName = nil;
    id rawLocalName = advertisementData[CBAdvertisementDataLocalNameKey];
    if ([rawLocalName isKindOfClass:[NSString class]]) {
        advName = (NSString *)rawLocalName;
    }
    NSString *devName = (advName && advName.length > 0)
        ? advName
        : ((peripheral.name && peripheral.name.length > 0) ? peripheral.name : @"");

    BOOL isApple = NO;
    id mfgObj = advertisementData[CBAdvertisementDataManufacturerDataKey];
    if ([mfgObj isKindOfClass:[NSData class]]) {
        NSData *mfg = (NSData *)mfgObj;
        if (mfg.length >= 2) {
            const uint8_t *bytes = (const uint8_t *)mfg.bytes;
            if (bytes && bytes[0] == 0x4C && bytes[1] == 0x00) {
                isApple = YES;
            }
        }
    }

    uint64_t nowMs = id_bt_monotonic_ms();
    os_unfair_lock_lock(&gBtLock);
    IDBleCacheEntry *entry = self.bleCache[uuid];
    if (!entry) {
        if (self.bleCache.count >= 128) {
            NSString *oldestKey = nil;
            uint64_t oldestTs = UINT64_MAX;
            for (NSString *k in self.bleCache) {
                IDBleCacheEntry *e = self.bleCache[k];
                if (e && e.lastSeenMs < oldestTs) {
                    oldestTs = e.lastSeenMs;
                    oldestKey = k;
                }
            }
            if (oldestKey) {
                [self.bleCache removeObjectForKey:oldestKey];
            }
        }
        entry = [[IDBleCacheEntry alloc] init];
        entry.uuid = uuid;
        entry.name = devName;
        self.bleCache[uuid] = entry;
    } else if (devName.length > 0) {
        entry.name = devName;
    }
    entry.rssi = rssiVal;
    entry.lastSeenMs = nowMs;
    if (isApple) {
        entry.isApple = YES;
    }
    os_unfair_lock_unlock(&gBtLock);
}

@end

static IDBluetoothBridge * _Nullable id_bt_shared_bridge(BOOL createIfNeeded) {
    if (!id_sidecar_has_gui_session()) {
        return nil;
    }
    os_unfair_lock_lock(&gBtLock);
    IDBluetoothBridge *b = gBtBridge;
    if (!b && createIfNeeded) {
        b = [[IDBluetoothBridge alloc] init];
        gBtBridge = b;
    }
    os_unfair_lock_unlock(&gBtLock);
    return b;
}

int32_t id_macos_bt_permission_status(void) {
    @autoreleasepool {
        if (!id_sidecar_has_gui_session()) {
            return 0;
        }
        CBManagerAuthorization auth = [CBManager authorization];
        if (auth == CBManagerAuthorizationAllowedAlways) {
            return 1;
        }
        if (auth == CBManagerAuthorizationDenied || auth == CBManagerAuthorizationRestricted) {
            return 2;
        }
        return 0;
    }
}

void id_macos_bt_set_ble_scanning(int32_t enabled) {
    @autoreleasepool {
        IDBluetoothBridge *bridge = id_bt_shared_bridge(enabled != 0);
        if (bridge) {
            [bridge setScanningEnabled:(enabled != 0)];
        }
    }
}

int32_t id_macos_bt_get_ble_rssi(const char *ble_id, int32_t *out_rssi, uint64_t *out_age_ms) {
    @autoreleasepool {
        if (!ble_id || !ble_id[0]) return 0;
        IDBluetoothBridge *bridge = id_bt_shared_bridge(NO);
        if (!bridge) return 0;
        NSString *key = [NSString stringWithUTF8String:ble_id];
        if (!key || key.length == 0) return 0;

        uint64_t nowMs = id_bt_monotonic_ms();
        BOOL found = NO;
        int32_t rssi = -120;
        uint64_t ageMs = 0;

        os_unfair_lock_lock(&gBtLock);
        IDBleCacheEntry *entry = bridge.bleCache[key];
        if (entry) {
            found = YES;
            rssi = entry.rssi;
            ageMs = (nowMs >= entry.lastSeenMs) ? (nowMs - entry.lastSeenMs) : 0;
        }
        os_unfair_lock_unlock(&gBtLock);

        if (!found) return 0;
        if (out_rssi) *out_rssi = rssi;
        if (out_age_ms) *out_age_ms = ageMs;
        return 1;
    }
}

int32_t id_macos_bt_probe_classic_rssi(const char *mac_str, uint32_t timeout_ms, int32_t *out_rssi) {
    @autoreleasepool {
        if (!mac_str || !mac_str[0] || !id_sidecar_has_gui_session()) {
            return 0;
        }
        NSString *nsMac = [NSString stringWithUTF8String:mac_str];
        if (!nsMac || nsMac.length < 11) {
            return 0;
        }
        IOBluetoothDevice *dev = [IOBluetoothDevice deviceWithAddressString:nsMac];
        if (!dev) {
            return 0;
        }

        BOOL alreadyConnected = [dev isConnected];
        BOOL openedHere = NO;
        if (!alreadyConnected) {
            uint32_t clampedMs = timeout_ms;
            if (clampedMs < 500) clampedMs = 500;
            if (clampedMs > 5000) clampedMs = 5000;
            // Bluetooth page timeout uses 0.625ms baseband slots (1600 slots/sec).
            uint32_t slots32 = (clampedMs * 1600u) / 1000u;
            if (slots32 > 65535u) slots32 = 65535u;
            IOReturn rc = [dev openConnection:nil
                              withPageTimeout:(BluetoothHCIPageTimeout)slots32
                       authenticationRequired:NO];
            if (rc != kIOReturnSuccess) {
                return 0;
            }
            openedHere = YES;
        }

        BluetoothHCIRSSIValue raw = [dev rawRSSI];
        if (raw == 127) {
            usleep(60000);
            raw = [dev rawRSSI];
        }

        if (openedHere) {
            [dev closeConnection];
        }

        int32_t rssiVal = (int32_t)raw;
        if (raw == 127 || rssiVal > 0 || rssiVal < -120) {
            return 0;
        }
        if (out_rssi) {
            *out_rssi = rssiVal;
        }
        return 1;
    }
}

char *id_macos_bt_list_devices_json(void) {
    @autoreleasepool {
        if (!id_sidecar_has_gui_session()) {
            return strdup("[]");
        }
        NSMutableArray *items = [NSMutableArray arrayWithCapacity:32];

        // 1) Paired Classic Bluetooth devices (fixed MAC addresses)
        NSArray *paired = [IOBluetoothDevice pairedDevices];
        for (id obj in paired) {
            if (![obj isKindOfClass:[IOBluetoothDevice class]]) continue;
            IOBluetoothDevice *dev = (IOBluetoothDevice *)obj;
            NSString *addr = [dev addressString];
            if (!addr || addr.length == 0) continue;
            NSString *normMac = [[addr stringByReplacingOccurrencesOfString:@"-" withString:@":"] uppercaseString];
            NSString *rawName = [dev name];
            NSString *name = (rawName && rawName.length > 0) ? rawName : normMac;
            BOOL connected = [dev isConnected];
            NSMutableDictionary *d = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                @"classic", @"kind",
                name, @"name",
                normMac, @"classic_mac",
                @(connected), @"connected",
                @([name localizedCaseInsensitiveContainsString:@"iPad"] || [name localizedCaseInsensitiveContainsString:@"iPhone"]), @"is_apple",
                nil];
            if (connected) {
                BluetoothHCIRSSIValue raw = [dev rawRSSI];
                int32_t rssiVal = (int32_t)raw;
                if (raw != 127 && rssiVal <= 0 && rssiVal >= -120) {
                    d[@"rssi_dbm"] = @(rssiVal);
                    d[@"age_ms"] = @(0);
                }
            }
            [items addObject:d];
        }

        // 2) Recently discovered BLE peripherals (seen in last 60s)
        IDBluetoothBridge *bridge = id_bt_shared_bridge(NO);
        if (bridge) {
            uint64_t nowMs = id_bt_monotonic_ms();
            os_unfair_lock_lock(&gBtLock);
            for (IDBleCacheEntry *entry in [bridge.bleCache allValues]) {
                if (!entry || !entry.uuid) continue;
                uint64_t ageMs = (nowMs >= entry.lastSeenMs) ? (nowMs - entry.lastSeenMs) : 0;
                if (ageMs > 60000ULL) continue;
                NSString *displayName = (entry.name && entry.name.length > 0)
                    ? [entry.name copy]
                    : (entry.isApple ? @"Apple BLE 设备" : @"BLE 设备");
                [items addObject:@{
                    @"kind": @"ble",
                    @"name": displayName,
                    @"ble_id": [entry.uuid copy],
                    @"rssi_dbm": @(entry.rssi),
                    @"age_ms": @(ageMs),
                    @"connected": @NO,
                    @"is_apple": @(entry.isApple),
                }];
            }
            os_unfair_lock_unlock(&gBtLock);
        }

        NSError *err = nil;
        NSData *data = [NSJSONSerialization dataWithJSONObject:items options:0 error:&err];
        if (!data || err) {
            return strdup("[]");
        }
        NSString *jsonStr = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (!jsonStr) {
            return strdup("[]");
        }
        const char *utf8 = [jsonStr UTF8String];
        return utf8 ? strdup(utf8) : strdup("[]");
    }
}
