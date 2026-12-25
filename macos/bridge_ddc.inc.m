// macOS DDC/CI VCP 0x60 input switching (dynamic Apple Silicon IOAVService symbols)
// and NSWorkspaceScreensDidWakeNotification display-wake callback.

#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef CFTypeRef (*id_IOAVServiceCreateWithServiceFn)(CFAllocatorRef, io_service_t);
typedef IOReturn (*id_IOAVServiceWriteI2CFn)(CFTypeRef, uint32_t, uint32_t, void *, uint32_t);
typedef IOReturn (*id_IOAVServiceReadI2CFn)(CFTypeRef, uint32_t, uint32_t, void *, uint32_t);

typedef struct {
    id_IOAVServiceCreateWithServiceFn create_with_service;
    id_IOAVServiceWriteI2CFn write_i2c;
    id_IOAVServiceReadI2CFn read_i2c;
} id_av_ddc_syms_t;

static id_av_ddc_syms_t id_resolve_av_ddc_syms(void) {
    id_av_ddc_syms_t syms;
    memset(&syms, 0, sizeof(syms));
    syms.create_with_service = (id_IOAVServiceCreateWithServiceFn)dlsym(
        RTLD_DEFAULT, "IOAVServiceCreateWithService");
    syms.write_i2c = (id_IOAVServiceWriteI2CFn)dlsym(
        RTLD_DEFAULT, "IOAVServiceWriteI2C");
    syms.read_i2c = (id_IOAVServiceReadI2CFn)dlsym(
        RTLD_DEFAULT, "IOAVServiceReadI2C");
    return syms;
}

static uint8_t id_ddc_checksum(uint8_t init, const uint8_t *bytes, size_t len) {
    uint8_t sum = init;
    for (size_t i = 0; i < len; i++) {
        sum ^= bytes[i];
    }
    return sum;
}

static int id_ddc_read_vcp60(id_av_ddc_syms_t syms, CFTypeRef svc, uint8_t *out_val) {
    if (!syms.write_i2c || !syms.read_i2c || !svc || !out_val) return -1;
    uint8_t req[4] = {0x82, 0x01, 0x60, 0x00};
    req[3] = id_ddc_checksum(0x6E ^ 0x51, req, 3);
    if (syms.write_i2c(svc, 0x37, 0x51, req, sizeof(req)) != kIOReturnSuccess) {
        return -1;
    }
    usleep(45000);
    uint8_t resp[12];
    memset(resp, 0, sizeof(resp));
    if (syms.read_i2c(svc, 0x37, 0x51, resp, sizeof(resp)) != kIOReturnSuccess) {
        return -1;
    }
    if (resp[0] == 0x6E && resp[2] == 0x02 && resp[3] == 0x00 && resp[4] == 0x60) {
        *out_val = resp[9];
        return 0;
    }
    return -1;
}

static int id_ddc_write_vcp60(id_av_ddc_syms_t syms, CFTypeRef svc, uint8_t val) {
    if (!syms.write_i2c || !svc) return -1;
    uint8_t pkt[6] = {0x84, 0x03, 0x60, 0x00, val, 0x00};
    pkt[5] = id_ddc_checksum(0x6E ^ 0x51, pkt, 5);
    int ok = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (syms.write_i2c(svc, 0x37, 0x51, pkt, sizeof(pkt)) == kIOReturnSuccess) {
            ok = 1;
        }
        usleep(15000);
    }
    return ok ? 0 : -1;
}

static void id_copy_cf_string_utf8(CFTypeRef val, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    buf[0] = '\0';
    if (val && CFGetTypeID(val) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)val, buf, (CFIndex)cap, kCFStringEncodingUTF8);
    }
}

static int id_is_external_av_service(io_service_t obj) {
    CFTypeRef loc = IORegistryEntryCreateCFProperty(
        obj, CFSTR("Location"), kCFAllocatorDefault, 0);
    if (!loc) return 0;
    char loc_buf[64];
    id_copy_cf_string_utf8(loc, loc_buf, sizeof(loc_buf));
    CFRelease(loc);
    return strcmp(loc_buf, "External") == 0;
}

static void id_json_escape_append(NSMutableString *dst, const char *raw) {
    NSString *s = [NSString stringWithUTF8String:(raw ? raw : "")];
    if (!s) s = @"";
    [dst appendString:@"\""];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar ch = [s characterAtIndex:i];
        if (ch == '"' || ch == '\\') {
            [dst appendFormat:@"\\%C", ch];
        } else if (ch < 0x20) {
            [dst appendString:@" "];
        } else {
            [dst appendFormat:@"%C", ch];
        }
    }
    [dst appendString:@"\""];
}

static void id_av_service_display_name(io_service_t obj, int idx, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    snprintf(buf, cap, "External Display %d", idx + 1);
    CFTypeRef prod = IORegistryEntryCreateCFProperty(
        obj, CFSTR("ProductName"), kCFAllocatorDefault, 0);
    if (!prod) return;
    char tmp[128];
    id_copy_cf_string_utf8(prod, tmp, sizeof(tmp));
    CFRelease(prod);
    if (tmp[0] != '\0') {
        snprintf(buf, cap, "%s", tmp);
    }
}

static int id_av_service_try_switch(
    id_av_ddc_syms_t syms,
    io_service_t obj,
    int idx,
    NSString *needle,
    unsigned char vcp_value,
    char *out_msg,
    int out_cap
) {
    CFTypeRef av = syms.create_with_service(kCFAllocatorDefault, obj);
    if (!av) return 0;
    char name_buf[128];
    id_av_service_display_name(obj, idx, name_buf, sizeof(name_buf));
    NSString *nameLower = [[NSString stringWithUTF8String:name_buf] lowercaseString];
    NSString *idLower = [NSString stringWithFormat:@"av:%d", idx];
    BOOL matches = needle.length == 0
        || [nameLower containsString:needle]
        || [idLower containsString:needle];
    int switched = 0;
    if (matches && id_ddc_write_vcp60(syms, av, vcp_value) == 0) {
        if (out_msg && out_cap > 0) {
            snprintf(out_msg, (size_t)out_cap, "%s", name_buf);
        }
        switched = 1;
    }
    CFRelease(av);
    return switched;
}

int id_macos_ddc_list_monitors(char *out_json, int out_cap) {
    if (!out_json || out_cap < 4) return -1;
    id_av_ddc_syms_t syms = id_resolve_av_ddc_syms();
    if (!syms.create_with_service || !syms.write_i2c) {
        snprintf(out_json, (size_t)out_cap, "[]");
        return 0;
    }
    io_iterator_t iter = 0;
    CFMutableDictionaryRef match = IOServiceMatching("DCPAVServiceProxy");
    if (!match || IOServiceGetMatchingServices(0, match, &iter) != KERN_SUCCESS) {
        snprintf(out_json, (size_t)out_cap, "[]");
        return 0;
    }
    NSMutableString *json = [NSMutableString stringWithString:@"["];
    int idx = 0;
    io_service_t obj = 0;
    while ((obj = IOIteratorNext(iter)) != 0) {
        if (id_is_external_av_service(obj)) {
            CFTypeRef av = syms.create_with_service(kCFAllocatorDefault, obj);
            if (av) {
                char name_buf[128];
                id_av_service_display_name(obj, idx, name_buf, sizeof(name_buf));
                uint8_t cur = 0;
                int has_cur = (id_ddc_read_vcp60(syms, av, &cur) == 0);
                if (idx > 0) [json appendString:@","];
                [json appendFormat:@"{\"index\":%d,\"id\":\"av:%d\",\"name\":", idx, idx];
                id_json_escape_append(json, name_buf);
                if (has_cur) {
                    [json appendFormat:@",\"ddc_supported\":true,\"current_input\":%u}", (unsigned)cur];
                } else {
                    [json appendString:@",\"ddc_supported\":true,\"current_input\":null}"];
                }
                idx++;
                CFRelease(av);
            }
        }
        IOObjectRelease(obj);
    }
    IOObjectRelease(iter);
    [json appendString:@"]"];
    const char *utf8 = [json UTF8String];
    if (!utf8 || (int)strlen(utf8) >= out_cap) {
        snprintf(out_json, (size_t)out_cap, "[]");
        return -1;
    }
    snprintf(out_json, (size_t)out_cap, "%s", utf8);
    return idx;
}

int id_macos_ddc_set_input(
    const char *monitor_match,
    unsigned char vcp_value,
    char *out_msg,
    int out_cap
) {
    if (out_msg && out_cap > 0) out_msg[0] = '\0';
    id_av_ddc_syms_t syms = id_resolve_av_ddc_syms();
    if (!syms.create_with_service || !syms.write_i2c) {
        if (out_msg && out_cap > 0) {
            snprintf(out_msg, (size_t)out_cap, "IOAVService unavailable on this Mac");
        }
        return -1;
    }
    io_iterator_t iter = 0;
    CFMutableDictionaryRef match = IOServiceMatching("DCPAVServiceProxy");
    if (!match || IOServiceGetMatchingServices(0, match, &iter) != KERN_SUCCESS) {
        if (out_msg && out_cap > 0) {
            snprintf(out_msg, (size_t)out_cap, "no external DCPAVServiceProxy found");
        }
        return -1;
    }
    NSString *needle = (monitor_match && monitor_match[0] != '\0')
        ? [[NSString stringWithUTF8String:monitor_match] lowercaseString]
        : @"";
    int idx = 0;
    int switched = 0;
    io_service_t obj = 0;
    while ((obj = IOIteratorNext(iter)) != 0) {
        if (id_is_external_av_service(obj)) {
            if (id_av_service_try_switch(syms, obj, idx, needle, vcp_value, out_msg, out_cap)) {
                switched = 1;
                IOObjectRelease(obj);
                break;
            }
            idx++;
        }
        IOObjectRelease(obj);
    }
    IOObjectRelease(iter);
    if (!switched && out_msg && out_cap > 0) {
        snprintf(out_msg, (size_t)out_cap, "no matching DDC/CI external display accepted VCP 0x60");
    }
    return switched ? 0 : -1;
}

typedef void (*id_display_wake_cb_t)(void);
static id_display_wake_cb_t g_id_display_wake_cb = NULL;
static id g_id_display_wake_observer = nil;

void id_macos_register_display_wake_callback(id_display_wake_cb_t cb) {
    g_id_display_wake_cb = cb;
    if (!cb) return;
    CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
    if (!sess) return;
    CFRelease(sess);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_id_display_wake_observer != nil) return;
        NSNotificationCenter *nc = [[NSWorkspace sharedWorkspace] notificationCenter];
        g_id_display_wake_observer = [nc
            addObserverForName:NSWorkspaceScreensDidWakeNotification
                        object:nil
                         queue:nil
                    usingBlock:^(NSNotification *note) {
                        (void)note;
                        id_display_wake_cb_t fn = g_id_display_wake_cb;
                        if (fn) fn();
                    }];
    });
}
