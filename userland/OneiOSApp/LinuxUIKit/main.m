/* SPDX-License-Identifier: MIT */
/*
 * OneiOS Companion App (org.oneios.ControlCenter)
 * Native arm64e iOS 27 UIKit system app following Apple iOS 27 Human Interface Guidelines.
 * Compiled on Linux against standard iOS frameworks only (UIKit, Foundation,
 * CoreFoundation, CoreGraphics, QuartzCore). Zero Apple private headers.
 */

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <notify.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* Canonical OneiOS host IPC & Ultra Island preference paths                  */
/* -------------------------------------------------------------------------- */

static NSString *const kOneiOSPrimaryRunDir = @"/private/var/oneios/run";
static NSString *const kOneiOSFallbackRunDir = @"/private/var/run/oneios";

static NSString *const kOneiOSTelemetryFile = @"telemetry.json";
static NSString *const kOneiOSControlSockFile = @"control.sock";
static NSString *const kOneiOSReturnReqFile = @"return.request";
static NSString *const kOneiOSRestartReqFile = @"restart.request";
static NSString *const kOneiOSImportWifiReqFile = @"import_wifi.request";
static NSString *const kOneiOSImportWifiRespFile = @"import_wifi.response.json";
static NSString *const kOneiOSPrivacyDisplayReqFile = @"privacy_display.request";
static NSString *const kOneiOSPenButtonReqFile = @"pen_button.request";
static NSString *const kOneiOSRecentLogFile = @"recent.log";

/* Exact path, keys, and Darwin notification read by userland/ultra-island/UltraIslandTweak.m */
static NSString *const kOneiOSIslandPlistPath = @"/private/var/mobile/Library/Preferences/com.oneios.island.plist";
static const char *const kOneiOSIslandNotifyName = "org.oneios.island.changed";
static const char *const kOneiOSIslandAppliedName = "org.oneios.island.applied";
static const struct sockaddr_un kIslandWake = {
    .sun_len = sizeof(struct sockaddr_un), .sun_family = AF_UNIX,
    .sun_path = "/private/var/mobile/Library/Preferences/.oneios-island.sock",
};
static NSString *const kOneiOSTelemetryUpdatedNotification = @"org.oneios.TelemetryUpdated";

static const double kUltraDefaultTopOffset = -5.5;
static const double kUltraDefaultCompactScale = 0.50;
static const NSUInteger kSparklineMaxSamples = 120;

/* -------------------------------------------------------------------------- */
/* Safe JSON accessors & HIG typography / Liquid Glass helpers                */
/* -------------------------------------------------------------------------- */

static NSDictionary *as_dict(id obj) {
    return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static NSArray *as_array(id obj) {
    return [obj isKindOfClass:[NSArray class]] ? (NSArray *)obj : nil;
}

static NSString *as_string(id obj) {
    return [obj isKindOfClass:[NSString class]] ? (NSString *)obj : nil;
}

static NSNumber *as_number(id obj) {
    return [obj isKindOfClass:[NSNumber class]] ? (NSNumber *)obj : nil;
}

static BOOL get_double(NSDictionary *dict, NSString *key, double *outVal) {
    NSNumber *n = as_number(dict[key]);
    if (!n) return NO;
    double v = n.doubleValue;
    if (!isfinite(v)) return NO;
    if (outVal) *outVal = v;
    return YES;
}

static BOOL get_bool(NSDictionary *dict, NSString *key, BOOL *outVal) {
    NSNumber *n = as_number(dict[key]);
    if (!n) return NO;
    if (outVal) *outVal = n.boolValue;
    return YES;
}

static UIFont *oneios_font(UIFontTextStyle style) {
    return [UIFont preferredFontForTextStyle:style];
}

static UIFont *oneios_mono_digit_font(UIFontTextStyle style, CGFloat baseSize, UIFontWeight weight) {
    UIFont *base = [UIFont monospacedDigitSystemFontOfSize:baseSize weight:weight];
    return [[UIFontMetrics metricsForTextStyle:style] scaledFontForFont:base];
}

static UIFont *oneios_mono_code_font(CGFloat baseSize) {
    UIFont *base = [UIFont monospacedSystemFontOfSize:baseSize weight:UIFontWeightRegular];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleCaption1] scaledFontForFont:base];
}

static UIImage *oneios_symbol(NSString *name, UIImageSymbolScale scale) {
    UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithScale:scale];
    UIImage *img = [UIImage systemImageNamed:name withConfiguration:cfg];
    return img ?: [UIImage systemImageNamed:name];
}

static UIVisualEffect *oneios_make_glass_effect(NSInteger glassStyle, UIColor *tint, BOOL interactive) {
    Class glassCls = NSClassFromString(@"UIGlassEffect");
    SEL factorySel = @selector(effectWithStyle:);
    if (glassCls && [glassCls respondsToSelector:factorySel]) {
        typedef UIVisualEffect *(*GlassFactoryFn)(id, SEL, NSInteger);
        GlassFactoryFn fn = (GlassFactoryFn)objc_msgSend;
        UIVisualEffect *fx = fn(glassCls, factorySel, glassStyle);
        if (fx) {
            SEL interSel = @selector(setInteractive:);
            if (interactive && [fx respondsToSelector:interSel]) {
                typedef void (*SetBoolFn)(id, SEL, BOOL);
                ((SetBoolFn)objc_msgSend)(fx, interSel, YES);
            }
            SEL tintSel = @selector(setTintColor:);
            if (tint && [fx respondsToSelector:tintSel]) {
                typedef void (*SetColorFn)(id, SEL, UIColor *);
                ((SetColorFn)objc_msgSend)(fx, tintSel, tint);
            }
            return fx;
        }
    }
    return [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemMaterial];
}

static UIVisualEffectView *oneios_glass_surface(UIColor *tint, BOOL interactive, CGFloat cornerRadius) {
    UIVisualEffect *fx = oneios_make_glass_effect(0, tint, interactive);
    UIVisualEffectView *card = [[UIVisualEffectView alloc] initWithEffect:fx];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.layer.cornerRadius = cornerRadius;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.layer.masksToBounds = YES;
    return card;
}

static UIColor *oneios_color_for_thermal_state(NSString *state) {
    NSString *s = state.lowercaseString;
    if ([s isEqualToString:@"critical"] || [s isEqualToString:@"emergency"] ||
        [s isEqualToString:@"trapping"] || [s isEqualToString:@"sleeping"]) {
        return UIColor.systemRedColor;
    }
    if ([s isEqualToString:@"serious"] || [s isEqualToString:@"heavy"] ||
        [s isEqualToString:@"hot"] || [s isEqualToString:@"severe"]) {
        return UIColor.systemOrangeColor;
    }
    if ([s isEqualToString:@"fair"] || [s isEqualToString:@"moderate"] ||
        [s isEqualToString:@"light"] || [s isEqualToString:@"warm"]) {
        return UIColor.systemYellowColor;
    }
    if ([s isEqualToString:@"nominal"] || [s isEqualToString:@"cool"] || [s isEqualToString:@"normal"]) {
        return UIColor.systemGreenColor;
    }
    return UIColor.secondaryLabelColor;
}

static UIColor *oneios_color_for_bridge_state(NSString *state) {
    NSString *s = state.lowercaseString;
    if ([s isEqualToString:@"ready"] || [s isEqualToString:@"online"]) {
        return UIColor.systemGreenColor;
    }
    if ([s isEqualToString:@"idle"] || [s isEqualToString:@"standby"]) {
        return UIColor.systemBlueColor;
    }
    if ([s isEqualToString:@"disabled"]) {
        return UIColor.secondaryLabelColor;
    }
    if ([s isEqualToString:@"unavailable"] || [s isEqualToString:@"degraded"]) {
        return UIColor.systemOrangeColor;
    }
    return UIColor.tertiaryLabelColor;
}

static NSString *oneios_pretty_state(NSString *raw) {
    if (!raw.length) return @"Unknown";
    return raw.capitalizedString;
}

/* -------------------------------------------------------------------------- */
/* Host Control IPC: /private/var/oneios/run (fallback /private/var/run/oneios) */
/* -------------------------------------------------------------------------- */

static NSString *oneios_active_run_dir(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if ([fm fileExistsAtPath:[kOneiOSPrimaryRunDir stringByAppendingPathComponent:kOneiOSTelemetryFile]]) {
        return kOneiOSPrimaryRunDir;
    }
    if ([fm fileExistsAtPath:kOneiOSPrimaryRunDir isDirectory:&isDir] && isDir) {
        return kOneiOSPrimaryRunDir;
    }
    isDir = NO;
    if ([fm fileExistsAtPath:[kOneiOSFallbackRunDir stringByAppendingPathComponent:kOneiOSTelemetryFile]]) {
        return kOneiOSFallbackRunDir;
    }
    if ([fm fileExistsAtPath:kOneiOSFallbackRunDir isDirectory:&isDir] && isDir) {
        return kOneiOSFallbackRunDir;
    }
    return kOneiOSPrimaryRunDir;
}

static NSString *oneios_resolve_read_path(NSString *fileName) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *primary = [kOneiOSPrimaryRunDir stringByAppendingPathComponent:fileName];
    if ([fm isReadableFileAtPath:primary]) {
        return primary;
    }
    NSString *fallback = [kOneiOSFallbackRunDir stringByAppendingPathComponent:fileName];
    if ([fm isReadableFileAtPath:fallback]) {
        return fallback;
    }
    return primary;
}

static BOOL oneios_atomic_write_data(NSString *path, NSData *data, NSString **errorOut) {
    if (!path.length || !data) {
        if (errorOut) *errorOut = @"Invalid path or payload";
        return NO;
    }
    NSString *dir = [path stringByDeletingLastPathComponent];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:dir]) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"%@ does not exist", dir];
        return NO;
    }
    NSString *tmpName = [NSString stringWithFormat:@".%@.oneios.%d.%u.tmp",
                                                   path.lastPathComponent,
                                                   getpid(),
                                                   arc4random()];
    NSString *tmpPath = [dir stringByAppendingPathComponent:tmpName];
    const char *cTmp = tmpPath.fileSystemRepresentation;
    const char *cDst = path.fileSystemRepresentation;

    int fd = open(cTmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"open temp failed: %s", strerror(errno)];
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    size_t offset = 0;
    while (remaining > 0) {
        ssize_t n = write(fd, bytes + offset, remaining);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            unlink(cTmp);
            if (errorOut) *errorOut = [NSString stringWithFormat:@"write failed: %s", strerror(saved)];
            return NO;
        }
        offset += (size_t)n;
        remaining -= (size_t)n;
    }
    (void)fchmod(fd, 0644);
    (void)fsync(fd);
    close(fd);
    if (rename(cTmp, cDst) != 0) {
        int saved = errno;
        unlink(cTmp);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"rename failed: %s", strerror(saved)];
        return NO;
    }
    return YES;
}

static BOOL oneios_send_control_socket(NSData *jsonLine, NSString **replyOut) {
    NSString *sockNSPath = oneios_resolve_read_path(kOneiOSControlSockFile);
    if (![[NSFileManager defaultManager] fileExistsAtPath:sockNSPath]) {
        return NO;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return NO;

    int nosig = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *sockPath = sockNSPath.fileSystemRepresentation;
    if (strlen(sockPath) >= sizeof(addr.sun_path)) {
        close(fd);
        return NO;
    }
    strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return NO;
    }

    const uint8_t *bytes = (const uint8_t *)jsonLine.bytes;
    size_t remaining = jsonLine.length;
    size_t offset = 0;
    while (remaining > 0) {
        ssize_t n = send(fd, bytes + offset, remaining, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return NO;
        }
        offset += (size_t)n;
        remaining -= (size_t)n;
    }

    char buf[4096];
    ssize_t r = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    if (r > 0) {
        buf[r] = '\0';
        if (replyOut) {
            *replyOut = [[NSString stringWithUTF8String:buf]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
    }
    return YES;
}

static NSString *oneios_trigger_restart_oneios(void) {
    NSString *reqPath = [oneios_active_run_dir() stringByAppendingPathComponent:kOneiOSRestartReqFile];
    NSString *marker = [NSString stringWithFormat:@"app: org.oneios.ControlCenter user requested restart at %.0f\n",
                                                  [[NSDate date] timeIntervalSince1970]];
    NSString *fileErr = nil;
    BOOL wroteFile = oneios_atomic_write_data(reqPath,
                                              [marker dataUsingEncoding:NSUTF8StringEncoding],
                                              &fileErr);
    if (wroteFile) {
        return [NSString stringWithFormat:@"Wrote %@. Restarting OneiOS...", reqPath];
    }
    return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                      fileErr ?: @"no active OneiOS session"];
}

static NSString *oneios_trigger_return_to_oneui(void) {
    NSString *json = @"{\"action\":\"return_to_android\",\"reason\":\"user requested return from OneiOS app\",\"source\":\"org.oneios.ControlCenter\",\"version\":1}\n";
    NSString *sockReply = nil;
    BOOL sentSock = oneios_send_control_socket([json dataUsingEncoding:NSUTF8StringEncoding], &sockReply);

    NSString *reqPath = [oneios_active_run_dir() stringByAppendingPathComponent:kOneiOSReturnReqFile];
    NSString *marker = [NSString stringWithFormat:@"app: org.oneios.ControlCenter user requested return at %.0f\n",
                                                  [[NSDate date] timeIntervalSince1970]];
    NSString *fileErr = nil;
    BOOL wroteFile = oneios_atomic_write_data(reqPath,
                                              [marker dataUsingEncoding:NSUTF8StringEncoding],
                                              &fileErr);
    if (sentSock && wroteFile) {
        return @"Return signal sent over control.sock and return.request.";
    }
    if (wroteFile) {
        return [NSString stringWithFormat:@"Wrote %@. Returning to One UI.", reqPath];
    }
    if (sentSock) {
        return sockReply.length ? sockReply : @"Return request accepted by control.sock.";
    }
    return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                      fileErr ?: @"no active OneiOS session"];
}

static NSString *oneios_trigger_import_wifi(void) {
    NSString *json = @"{\"action\":\"import_wifi\",\"reason\":\"user opted in to import saved Wi-Fi networks\",\"source\":\"org.oneios.ControlCenter\",\"version\":1}\n";
    NSData *payload = [json dataUsingEncoding:NSUTF8StringEncoding];
    NSString *sockReply = nil;
    if (oneios_send_control_socket(payload, &sockReply)) {
        return sockReply.length ? sockReply : @"Wi-Fi import request sent over control.sock.";
    }
    NSString *reqPath = [oneios_active_run_dir() stringByAppendingPathComponent:kOneiOSImportWifiReqFile];
    NSString *fileErr = nil;
    if (oneios_atomic_write_data(reqPath, payload, &fileErr)) {
        return [NSString stringWithFormat:@"Queued opt-in Wi-Fi import at %@.", reqPath];
    }
    return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                      fileErr ?: @"no active OneiOS session"];
}

static NSString *oneios_trigger_pen_button(NSString *mapping, NSString *requestID) {
    NSMutableDictionary *request = [@{
        @"action": @"pen_button",
        @"mapping": mapping ?: @"none",
        @"request_id": requestID ?: @"",
        @"source": @"org.oneios.ControlCenter",
        @"version": @1,
    } mutableCopy];
    NSError *jsonError = nil;
    NSData *payload = [NSJSONSerialization dataWithJSONObject:request options:0 error:&jsonError];
    if (!payload) {
        return [NSString stringWithFormat:@"S Pen action request failed (%@).",
                                          jsonError.localizedDescription ?: @"JSON error"];
    }
    NSString *reqPath = [oneios_active_run_dir() stringByAppendingPathComponent:kOneiOSPenButtonReqFile];
    if ([[NSFileManager defaultManager] fileExistsAtPath:reqPath]) {
        return @"Host has not collected the previous S Pen action request.";
    }
    NSString *fileErr = nil;
    if (!oneios_atomic_write_data(reqPath, payload, &fileErr)) {
        return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                          fileErr ?: @"no active OneiOS session"];
    }
    return nil;
}

static NSString *oneios_pen_action_label(NSString *action) {
    NSString *value = action.length ? action.lowercaseString : @"none";
    if ([value isEqualToString:@"action_button"]) return @"Action Button";
    if ([value isEqualToString:@"media_play_pause"]) return @"Play/Pause";
    if ([value isEqualToString:@"media_next"]) return @"Next Track";
    if ([value isEqualToString:@"media_previous"]) return @"Previous Track";
    if ([value isEqualToString:@"volume_up"]) return @"Volume Up";
    if ([value isEqualToString:@"volume_down"]) return @"Volume Down";
    if ([value isEqualToString:@"mute"]) return @"Mute/Unmute";
    return @"Off";
}

static NSString *oneios_trigger_privacy_display(NSNumber *enable, NSNumber *level, NSString *requestID) {
    NSMutableDictionary *request = [@{
        @"action": @"privacy_display",
        @"request_id": requestID,
        @"source": @"org.oneios.ControlCenter",
        @"version": @1,
    } mutableCopy];
    if (enable) request[@"enable"] = enable;
    if (level) request[@"level"] = level;
    if (level) {
        request[@"reason"] = [level boolValue]
            ? @"user enabled Maximum Privacy from OneiOS app"
            : @"user disabled Maximum Privacy from OneiOS app";
    } else {
        request[@"reason"] = [enable boolValue]
            ? @"user enabled Privacy Display from OneiOS app"
            : @"user disabled Privacy Display from OneiOS app";
    }
    NSError *jsonError = nil;
    NSData *payload = [NSJSONSerialization dataWithJSONObject:request options:0 error:&jsonError];
    if (!payload) {
        return [NSString stringWithFormat:@"Privacy Display request failed (%@).",
                                          jsonError.localizedDescription ?: @"JSON error"];
    }
    NSString *reqPath = [oneios_active_run_dir() stringByAppendingPathComponent:kOneiOSPrivacyDisplayReqFile];
    if ([[NSFileManager defaultManager] fileExistsAtPath:reqPath]) {
        return @"Host has not collected the previous Privacy Display request.";
    }
    NSString *fileErr = nil;
    if (!oneios_atomic_write_data(reqPath, payload, &fileErr)) {
        return [NSString stringWithFormat:@"Host control bridge unavailable (%@).",
                                          fileErr ?: @"no active OneiOS session"];
    }
    return nil;
}

/* -------------------------------------------------------------------------- */
/* Telemetry Store (1s NSTimer polling /private/var/oneios/run/telemetry.json)*/
/* -------------------------------------------------------------------------- */

@interface OneiOSTelemetryStore : NSObject
@property(nonatomic, strong, readonly) NSDictionary *snapshot;
@property(nonatomic, assign, readonly) BOOL hostConnected;
@property(nonatomic, copy, readonly) NSString *telemetryPath;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *socHistory;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *caseHistory;
@property(nonatomic, strong, readonly) NSArray<NSNumber *> *batteryHistory;
+ (instancetype)sharedStore;
- (void)start;
- (void)refreshNow;
@end

@implementation OneiOSTelemetryStore {
    dispatch_queue_t _ioQueue;
    NSTimer *_timer;
    NSDictionary *_snapshot;
    BOOL _hostConnected;
    NSString *_telemetryPath;
    NSMutableArray<NSNumber *> *_socHist;
    NSMutableArray<NSNumber *> *_caseHist;
    NSMutableArray<NSNumber *> *_battHist;
}

+ (instancetype)sharedStore {
    static OneiOSTelemetryStore *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[OneiOSTelemetryStore alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _ioQueue = dispatch_queue_create("org.oneios.telemetry.io", DISPATCH_QUEUE_SERIAL);
        _telemetryPath = [kOneiOSPrimaryRunDir stringByAppendingPathComponent:kOneiOSTelemetryFile];
        _socHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
        _caseHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
        _battHist = [NSMutableArray arrayWithCapacity:kSparklineMaxSamples];
    }
    return self;
}

- (NSDictionary *)snapshot {
    return _snapshot;
}

- (BOOL)hostConnected {
    return _hostConnected;
}

- (NSString *)telemetryPath {
    return _telemetryPath;
}

- (NSArray<NSNumber *> *)socHistory {
    return [_socHist copy];
}

- (NSArray<NSNumber *> *)caseHistory {
    return [_caseHist copy];
}

- (NSArray<NSNumber *> *)batteryHistory {
    return [_battHist copy];
}

- (void)start {
    if (_timer) return;
    [self refreshNow];
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                              target:self
                                            selector:@selector(refreshNow)
                                            userInfo:nil
                                             repeats:YES];
}

- (void)appendSample:(double)value toArray:(NSMutableArray<NSNumber *> *)arr {
    [arr addObject:@(value)];
    if (arr.count > kSparklineMaxSamples) {
        [arr removeObjectAtIndex:0];
    }
}

- (void)refreshNow {
    dispatch_async(_ioQueue, ^{
        NSString *resolved = oneios_resolve_read_path(kOneiOSTelemetryFile);
        NSData *data = [NSData dataWithContentsOfFile:resolved];
        NSDictionary *parsed = nil;
        if (data.length > 0) {
            id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            parsed = as_dict(obj);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_telemetryPath = resolved;
            if (parsed) {
                self->_snapshot = parsed;
                self->_hostConnected = YES;
                NSDictionary *th = as_dict(parsed[@"thermal"]);
                double soc = 0.0, kase = 0.0, batt = 0.0;
                if (get_double(th, @"soc_c", &soc)) {
                    [self appendSample:soc toArray:self->_socHist];
                }
                if (get_double(th, @"case_c", &kase)) {
                    [self appendSample:kase toArray:self->_caseHist];
                }
                if (get_double(th, @"battery_c", &batt)) {
                    [self appendSample:batt toArray:self->_battHist];
                }
            } else {
                self->_hostConnected = NO;
            }
            [[NSNotificationCenter defaultCenter] postNotificationName:kOneiOSTelemetryUpdatedNotification
                                                                object:self];
        });
    });
}

@end

/* -------------------------------------------------------------------------- */
/* Table View Subclass for Smooth Sliders inside InsetGrouped Tables          */
/* -------------------------------------------------------------------------- */

@interface OneiOSControlTableView : UITableView
@end

@implementation OneiOSControlTableView

- (BOOL)touchesShouldCancelInContentView:(UIView *)view {
    if ([view isKindOfClass:[UISlider class]] ||
        [view isKindOfClass:[UISwitch class]] ||
        [view isKindOfClass:[UISegmentedControl class]]) {
        return NO;
    }
    return [super touchesShouldCancelInContentView:view];
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 1: Overview (iOS 27 HIG InsetGrouped + Floating Liquid Glass Summary)  */
/* -------------------------------------------------------------------------- */

@interface OneiOSOverviewViewController : UITableViewController
@end

@implementation OneiOSOverviewViewController {
    UIView *_heroHeaderWrapper;
    UILabel *_heroDeviceLabel;
    UILabel *_heroSubtitleLabel;
    UILabel *_heroStatePill;
    UILabel *_heroSocValue;
    UILabel *_heroCaseValue;
    UILabel *_heroBattValue;
    UILabel *_heroFpsValue;
    NSArray<NSArray<NSString *> *> *_bridgeDefs;
    NSString *_actionStatusText;
    NSString *_privacyRequestID;
    NSString *_privacyError;
    BOOL _privacyEnablePending;
    BOOL _privacyEnableValue;
    BOOL _privacyLevelPending;
    BOOL _privacyLevelValue;
    NSString *_penRequestID;
    NSString *_penError;
    NSString *_penPendingAction;
}

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        self.title = @"OneiOS";
        _actionStatusText = @"Saved Wi-Fi import is strictly opt-in.";
        _bridgeDefs = @[
            @[ @"wifi", @"Wi-Fi", @"wifi" ],
            @[ @"bt", @"Bluetooth", @"antenna.radiowaves.left.and.right" ],
            @[ @"camera", @"Camera", @"camera.fill" ],
            @[ @"audio", @"Audio", @"speaker.wave.2.fill" ],
            @[ @"gnss", @"GNSS / GPS", @"location.fill" ],
            @[ @"baseband", @"Baseband", @"antenna.radiowaves.left.and.right.circle" ],
            @[ @"brightness", @"Brightness", @"sun.max.fill" ],
            @[ @"haptics", @"Haptics", @"waveform" ],
        ];
    }
    return self;
}

- (UILabel *)makeHeroMetricColumnIn:(UIStackView *)row title:(NSString *)title color:(UIColor *)color {
    UIStackView *col = [[UIStackView alloc] init];
    col.axis = UILayoutConstraintAxisVertical;
    col.alignment = UIStackViewAlignmentLeading;
    col.spacing = 2.0;

    UILabel *k = [[UILabel alloc] init];
    k.text = title;
    k.font = oneios_font(UIFontTextStyleCaption1);
    k.textColor = UIColor.secondaryLabelColor;
    k.adjustsFontForContentSizeCategory = YES;

    UILabel *v = [[UILabel alloc] init];
    v.text = @"--";
    v.font = oneios_mono_digit_font(UIFontTextStyleHeadline, 17.0, UIFontWeightSemibold);
    v.textColor = color;
    v.adjustsFontForContentSizeCategory = YES;
    v.adjustsFontSizeToFitWidth = YES;
    v.minimumScaleFactor = 0.75;

    [col addArrangedSubview:k];
    [col addArrangedSubview:v];
    [row addArrangedSubview:col];
    return v;
}

- (UIView *)buildHeroHeaderView {
    UIView *wrapper = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 390.0, 146.0)];
    wrapper.backgroundColor = UIColor.clearColor;

    UIVisualEffectView *glass = oneios_glass_surface(nil, NO, 20.0);
    [wrapper addSubview:glass];

    UIStackView *vStack = [[UIStackView alloc] init];
    vStack.translatesAutoresizingMaskIntoConstraints = NO;
    vStack.axis = UILayoutConstraintAxisVertical;
    vStack.spacing = 12.0;
    [glass.contentView addSubview:vStack];

    /* Top row: device info + thermal state capsule */
    UIStackView *topRow = [[UIStackView alloc] init];
    topRow.axis = UILayoutConstraintAxisHorizontal;
    topRow.alignment = UIStackViewAlignmentCenter;
    topRow.spacing = 8.0;

    UIStackView *idStack = [[UIStackView alloc] init];
    idStack.axis = UILayoutConstraintAxisVertical;
    idStack.spacing = 2.0;

    _heroDeviceLabel = [[UILabel alloc] init];
    _heroDeviceLabel.text = @"OneiOS Session";
    _heroDeviceLabel.font = oneios_font(UIFontTextStyleHeadline);
    _heroDeviceLabel.textColor = UIColor.labelColor;
    _heroDeviceLabel.adjustsFontForContentSizeCategory = YES;

    _heroSubtitleLabel = [[UILabel alloc] init];
    _heroSubtitleLabel.text = @"Waiting for host telemetry...";
    _heroSubtitleLabel.font = oneios_font(UIFontTextStyleFootnote);
    _heroSubtitleLabel.textColor = UIColor.secondaryLabelColor;
    _heroSubtitleLabel.adjustsFontForContentSizeCategory = YES;

    [idStack addArrangedSubview:_heroDeviceLabel];
    [idStack addArrangedSubview:_heroSubtitleLabel];

    _heroStatePill = [[UILabel alloc] init];
    _heroStatePill.text = @"  WAITING  ";
    _heroStatePill.font = oneios_mono_digit_font(UIFontTextStyleCaption2, 11.0, UIFontWeightBold);
    _heroStatePill.textColor = UIColor.secondaryLabelColor;
    _heroStatePill.backgroundColor = [UIColor.secondaryLabelColor colorWithAlphaComponent:0.14];
    _heroStatePill.layer.cornerRadius = 10.0;
    _heroStatePill.layer.masksToBounds = YES;
    _heroStatePill.textAlignment = NSTextAlignmentCenter;
    [_heroStatePill setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [_heroStatePill setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [_heroStatePill.heightAnchor constraintGreaterThanOrEqualToConstant:22.0].active = YES;

    [topRow addArrangedSubview:idStack];
    [topRow addArrangedSubview:_heroStatePill];
    [vStack addArrangedSubview:topRow];

    /* Hairline divider */
    UIView *divider = [[UIView alloc] init];
    divider.backgroundColor = UIColor.separatorColor;
    [divider.heightAnchor constraintEqualToConstant:0.5].active = YES;
    [vStack addArrangedSubview:divider];

    /* 4-column live KPI strip */
    UIStackView *kpiRow = [[UIStackView alloc] init];
    kpiRow.axis = UILayoutConstraintAxisHorizontal;
    kpiRow.distribution = UIStackViewDistributionFillEqually;
    kpiRow.spacing = 8.0;
    _heroSocValue = [self makeHeroMetricColumnIn:kpiRow title:@"SoC" color:UIColor.systemBlueColor];
    _heroCaseValue = [self makeHeroMetricColumnIn:kpiRow title:@"Case" color:UIColor.systemOrangeColor];
    _heroBattValue = [self makeHeroMetricColumnIn:kpiRow title:@"Battery" color:UIColor.systemGreenColor];
    _heroFpsValue = [self makeHeroMetricColumnIn:kpiRow title:@"Display" color:UIColor.labelColor];
    [vStack addArrangedSubview:kpiRow];

    [NSLayoutConstraint activateConstraints:@[
        [glass.topAnchor constraintEqualToAnchor:wrapper.topAnchor constant:8.0],
        [glass.bottomAnchor constraintEqualToAnchor:wrapper.bottomAnchor constant:-8.0],
        [glass.leadingAnchor constraintEqualToAnchor:wrapper.leadingAnchor constant:20.0],
        [glass.trailingAnchor constraintEqualToAnchor:wrapper.trailingAnchor constant:-20.0],

        [vStack.topAnchor constraintEqualToAnchor:glass.contentView.topAnchor constant:14.0],
        [vStack.bottomAnchor constraintEqualToAnchor:glass.contentView.bottomAnchor constant:-14.0],
        [vStack.leadingAnchor constraintEqualToAnchor:glass.contentView.leadingAnchor constant:16.0],
        [vStack.trailingAnchor constraintEqualToAnchor:glass.contentView.trailingAnchor constant:-16.0],
    ]];
    return wrapper;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.tableView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 48.0;

    _heroHeaderWrapper = [self buildHeroHeaderView];
    self.tableView.tableHeaderView = _heroHeaderWrapper;

    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(onPullToRefresh:) forControlEvents:UIControlEventValueChanged];
    self.refreshControl = rc;

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onTelemetryUpdated)
                                                 name:kOneiOSTelemetryUpdatedNotification
                                               object:nil];
    [self updateHeaderMetrics];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (_heroHeaderWrapper && self.tableView.bounds.size.width > 0.0) {
        CGFloat width = self.tableView.bounds.size.width;
        if (fabs(_heroHeaderWrapper.frame.size.width - width) > 0.5) {
            CGRect f = _heroHeaderWrapper.frame;
            f.size.width = width;
            _heroHeaderWrapper.frame = f;
            self.tableView.tableHeaderView = _heroHeaderWrapper;
        }
    }
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onPullToRefresh:(UIRefreshControl *)sender {
    [[OneiOSTelemetryStore sharedStore] refreshNow];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(350 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                       [sender endRefreshing];
                   });
}

- (void)updateHeaderMetrics {
    OneiOSTelemetryStore *store = [OneiOSTelemetryStore sharedStore];
    NSDictionary *snap = store.snapshot;
    if (!store.hostConnected || !snap) {
        _heroDeviceLabel.text = @"OneiOS";
        _heroSubtitleLabel.text = [NSString stringWithFormat:@"Waiting for %@", store.telemetryPath];
        _heroStatePill.text = @"  OFFLINE  ";
        _heroStatePill.textColor = UIColor.secondaryLabelColor;
        _heroStatePill.backgroundColor = [UIColor.secondaryLabelColor colorWithAlphaComponent:0.14];
        _heroSocValue.text = @"--";
        _heroCaseValue.text = @"--";
        _heroBattValue.text = @"--";
        _heroFpsValue.text = @"--";
        return;
    }

    NSString *device = as_string(snap[@"device"]) ?: @"Galaxy Ultra";
    NSString *engine = as_string(snap[@"engine"]) ?: @"ikernel";
    double uptime = 0.0;
    get_double(snap, @"uptime_s", &uptime);
    unsigned long up = (unsigned long)llround(uptime);
    _heroDeviceLabel.text = device;
    _heroSubtitleLabel.text = [NSString stringWithFormat:@"%@  ·  up %lum %02lus", engine, up / 60, up % 60];

    NSDictionary *th = as_dict(snap[@"thermal"]);
    NSString *thState = as_string(th[@"state"]) ?: @"unknown";
    UIColor *thColor = oneios_color_for_thermal_state(thState);
    _heroStatePill.text = [NSString stringWithFormat:@"  %@  ", thState.uppercaseString];
    _heroStatePill.textColor = thColor;
    _heroStatePill.backgroundColor = [thColor colorWithAlphaComponent:0.16];

    double soc = 0.0, kase = 0.0, battPct = 0.0, battC = 0.0, fps = 0.0;
    BOOL hasSoc = get_double(th, @"soc_c", &soc);
    BOOL hasCase = get_double(th, @"case_c", &kase);
    BOOL hasPct = get_double(th, @"battery_pct", &battPct);
    BOOL hasBattC = get_double(th, @"battery_c", &battC);
    NSDictionary *disp = as_dict(snap[@"display"]);
    BOOL hasFps = get_double(disp, @"fps", &fps);

    _heroSocValue.text = hasSoc ? [NSString stringWithFormat:@"%.1f°C", soc] : @"--";
    _heroCaseValue.text = hasCase ? [NSString stringWithFormat:@"%.1f°C", kase] : @"--";
    if (hasPct) {
        _heroBattValue.text = [NSString stringWithFormat:@"%.0f%%", battPct];
    } else if (hasBattC) {
        _heroBattValue.text = [NSString stringWithFormat:@"%.1f°C", battC];
    } else {
        _heroBattValue.text = @"--";
    }
    _heroFpsValue.text = hasFps ? [NSString stringWithFormat:@"%.0f FPS", fps] : @"--";
}

- (void)onTelemetryUpdated {
    [self updateHeaderMetrics];
    if (_privacyRequestID) [self checkPrivacyReply];
    if (_penRequestID) [self checkPenReply];
    if (!self.tableView.isDragging && !self.tableView.isDecelerating) {
        [self.tableView reloadData];
    }
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return 5;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return 7; /* Live Telemetry */
        case 1: return (NSInteger)_bridgeDefs.count; /* Hardware Bridges */
        case 2: return 2; /* Display */
        case 3: return 1; /* S Pen */
        case 4: return 3; /* Session Actions */
        default: return 0;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return @"Live Telemetry";
        case 1: return @"Hardware Bridges";
        case 2: return @"Display";
        case 3: return @"S Pen";
        case 4: return @"Session Actions";
        default: return nil;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section == 2) return _privacyError ?: @"S26 Ultra panel privacy control.";
    if (section == 3) return _penError ?: @"Action Button follows the side button's press-and-hold; other actions trigger on press.";
    if (section == 4) return _actionStatusText;
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    NSDictionary *snap = [OneiOSTelemetryStore sharedStore].snapshot;
    BOOL connected = [OneiOSTelemetryStore sharedStore].hostConnected && snap != nil;

    if (indexPath.section == 0) {
        static NSString *const kMetricId = @"MetricCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kMetricId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kMetricId];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
            cell.detailTextLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 15.0, UIFontWeightRegular);
            cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
            cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
        }
        NSDictionary *th = as_dict(snap[@"thermal"]);
        NSDictionary *disp = as_dict(snap[@"display"]);
        NSDictionary *cpu = as_dict(snap[@"cpu"]);
        NSDictionary *gpu = as_dict(snap[@"gpu"]);
        NSDictionary *mem = as_dict(snap[@"memory"]);

        NSString *title = @"";
        NSString *value = @"--";
        NSString *sym = @"circle";
        UIColor *tint = UIColor.systemBlueColor;

        switch (indexPath.row) {
            case 0: {
                title = @"SoC Temperature";
                sym = @"flame.fill";
                tint = UIColor.systemOrangeColor;
                double v = 0.0;
                if (connected && get_double(th, @"soc_c", &v)) {
                    value = [NSString stringWithFormat:@"%.1f °C", v];
                    if (v >= 85.0) tint = UIColor.systemRedColor;
                }
                break;
            }
            case 1: {
                title = @"Case Temperature";
                sym = @"thermometer.medium";
                tint = UIColor.systemBlueColor;
                double v = 0.0;
                if (connected && get_double(th, @"case_c", &v)) {
                    value = [NSString stringWithFormat:@"%.1f °C", v];
                    if (v >= 46.0) tint = UIColor.systemRedColor;
                    else if (v >= 42.0) tint = UIColor.systemOrangeColor;
                }
                break;
            }
            case 2: {
                title = @"Battery";
                sym = @"battery.100percent";
                tint = UIColor.systemGreenColor;
                double c = 0.0, pct = 0.0, ma = 0.0;
                BOOL hasC = connected && get_double(th, @"battery_c", &c);
                BOOL hasP = connected && get_double(th, @"battery_pct", &pct);
                BOOL hasM = connected && get_double(th, @"battery_ma", &ma);
                NSMutableArray<NSString *> *parts = [NSMutableArray array];
                if (hasP) [parts addObject:[NSString stringWithFormat:@"%.0f%%", pct]];
                if (hasC) [parts addObject:[NSString stringWithFormat:@"%.1f °C", c]];
                if (hasM) [parts addObject:[NSString stringWithFormat:@"%.0f mA", ma]];
                if (parts.count > 0) value = [parts componentsJoinedByString:@" · "];
                break;
            }
            case 3: {
                title = @"Display";
                sym = @"display";
                tint = UIColor.systemIndigoColor;
                double fps = 0.0, hz = 0.0, w = 0.0, h = 0.0;
                BOOL hasFps = connected && get_double(disp, @"fps", &fps);
                BOOL hasHz = connected && get_double(disp, @"target_hz", &hz);
                BOOL hasRes = connected && get_double(disp, @"width", &w) && get_double(disp, @"height", &h);
                if (hasFps && hasHz) {
                    value = [NSString stringWithFormat:@"%.1f FPS / %.0f Hz", fps, hz];
                } else if (hasRes && hasHz) {
                    value = [NSString stringWithFormat:@"%.0f×%.0f @ %.0f Hz", w, h, hz];
                } else if (hasHz) {
                    value = [NSString stringWithFormat:@"%.0f Hz", hz];
                }
                break;
            }
            case 4: {
                title = @"CPU Load";
                sym = @"cpu";
                tint = UIColor.systemBlueColor;
                double pct = 0.0;
                if (connected && get_double(cpu, @"total_pct", &pct)) {
                    value = [NSString stringWithFormat:@"%.1f%%", pct];
                }
                break;
            }
            case 5: {
                title = @"GPU";
                sym = @"square.3.layers.3d";
                tint = UIColor.systemTealColor;
                double freq = 0.0, maxF = 0.0, busy = 0.0;
                BOOL hasF = connected && get_double(gpu, @"freq_mhz", &freq);
                BOOL hasM = connected && get_double(gpu, @"max_mhz", &maxF);
                BOOL hasB = connected && get_double(gpu, @"busy_pct", &busy);
                if (hasF) {
                    NSString *clk = hasM
                        ? [NSString stringWithFormat:@"%.0f/%.0f MHz", freq, maxF]
                        : [NSString stringWithFormat:@"%.0f MHz", freq];
                    value = hasB ? [NSString stringWithFormat:@"%@ · %.0f%%", clk, busy] : clk;
                }
                break;
            }
            case 6: {
                title = @"Memory & Swap";
                sym = @"memorychip";
                tint = UIColor.systemGreenColor;
                double used = 0.0, total = 0.0, swap = 0.0;
                BOOL hasU = connected && get_double(mem, @"used_mib", &used);
                BOOL hasT = connected && get_double(mem, @"total_mib", &total);
                BOOL hasS = connected && get_double(mem, @"swap_out_kib_s", &swap);
                if (hasU && hasT) {
                    double sw = hasS ? swap : 0.0;
                    value = [NSString stringWithFormat:@"%.0f/%.0f MiB · %.0f KiB/s", used, total, sw];
                    if (sw > 0.1) tint = UIColor.systemOrangeColor;
                }
                break;
            }
            default:
                break;
        }
        cell.textLabel.text = title;
        cell.detailTextLabel.text = value;
        cell.imageView.image = oneios_symbol(sym, UIImageSymbolScaleMedium);
        cell.imageView.tintColor = tint;
        return cell;
    }

    if (indexPath.section == 1) {
        static NSString *const kBridgeId = @"BridgeCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kBridgeId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kBridgeId];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
            cell.detailTextLabel.font = oneios_font(UIFontTextStyleSubheadline);
            cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
        }
        NSArray<NSString *> *def = _bridgeDefs[(NSUInteger)indexPath.row];
        NSString *key = def[0];
        NSString *name = def[1];
        NSString *sym = def[2];
        NSDictionary *bridges = as_dict(snap[@"bridges"]);
        NSString *state = connected ? (as_string(bridges[key]) ?: @"unknown") : @"unknown";
        UIColor *stColor = oneios_color_for_bridge_state(state);

        cell.textLabel.text = name;
        cell.detailTextLabel.text = oneios_pretty_state(state);
        cell.detailTextLabel.textColor = stColor;
        cell.imageView.image = oneios_symbol(sym, UIImageSymbolScaleMedium);
        cell.imageView.tintColor = stColor;
        return cell;
    }

    if (indexPath.section == 2) {
        NSDictionary *privacy = as_dict(snap[@"privacy_display"]);
        BOOL available = connected && privacy != nil && [as_number(privacy[@"available"]) boolValue];
        BOOL enabled = _privacyEnablePending ? _privacyEnableValue
                                             : (available && [as_number(privacy[@"enabled"]) boolValue]);
        BOOL maximum = _privacyLevelPending ? _privacyLevelValue
                                            : (available && [as_number(privacy[@"level"]) integerValue] != 0);
        if (indexPath.row == 0) {
            static NSString *const kPrivacyEnableId = @"PrivacyEnableCell";
            UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kPrivacyEnableId];
            if (!cell) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kPrivacyEnableId];
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
                cell.textLabel.font = oneios_font(UIFontTextStyleBody);
                cell.textLabel.adjustsFontForContentSizeCategory = YES;
                cell.detailTextLabel.font = oneios_font(UIFontTextStyleSubheadline);
                cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
                UISwitch *toggle = [[UISwitch alloc] init];
                toggle.accessibilityLabel = @"Privacy Display";
                [toggle addTarget:self action:@selector(onPrivacyEnableChanged:) forControlEvents:UIControlEventValueChanged];
                cell.accessoryView = toggle;
            }
            UISwitch *toggle = (UISwitch *)cell.accessoryView;
            cell.textLabel.text = @"Privacy Display";
            cell.imageView.image = oneios_symbol(@"eye.slash.fill", UIImageSymbolScaleMedium);
            cell.imageView.tintColor = UIColor.systemIndigoColor;
            if (!connected) {
                cell.detailTextLabel.text = @"Waiting for host";
                cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
            } else if (!available) {
                cell.detailTextLabel.text = @"Unavailable";
                cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
            } else {
                cell.detailTextLabel.text = enabled ? @"On" : @"Off";
                cell.detailTextLabel.textColor = enabled ? UIColor.systemIndigoColor : UIColor.secondaryLabelColor;
            }
            toggle.on = enabled;
            toggle.enabled = available && !_privacyRequestID;
            return cell;
        }
        static NSString *const kPrivacyLevelId = @"PrivacyMaximumCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kPrivacyLevelId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kPrivacyLevelId];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
            cell.detailTextLabel.font = oneios_font(UIFontTextStyleSubheadline);
            cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
            UISwitch *toggle = [[UISwitch alloc] init];
            toggle.accessibilityLabel = @"Maximum Privacy";
            [toggle addTarget:self action:@selector(onPrivacyMaximumChanged:) forControlEvents:UIControlEventValueChanged];
            cell.accessoryView = toggle;
        }
        UISwitch *toggle = (UISwitch *)cell.accessoryView;
        cell.textLabel.text = @"Maximum Privacy";
        cell.imageView.image = oneios_symbol(@"eye.fill", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemPurpleColor;
        if (!connected) {
            cell.detailTextLabel.text = @"Waiting for host";
            cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else if (!available) {
            cell.detailTextLabel.text = @"Unavailable";
            cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else {
            cell.detailTextLabel.text = maximum ? @"On" : @"Off";
            cell.detailTextLabel.textColor = maximum ? UIColor.systemPurpleColor : UIColor.secondaryLabelColor;
        }
        toggle.on = maximum;
        toggle.enabled = available && !_privacyRequestID;
        return cell;
    }

    if (indexPath.section == 3) {
        static NSString *const kPenActionId = @"PenActionCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kPenActionId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kPenActionId];
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
            cell.detailTextLabel.font = oneios_font(UIFontTextStyleSubheadline);
            cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        }
        NSDictionary *pen = as_dict(snap[@"pen_button"]);
        BOOL available = connected && pen != nil && [as_number(pen[@"available"]) boolValue];
        NSString *action = _penPendingAction;
        if (!action.length) {
            action = available ? (as_string(pen[@"action"]) ?: @"none") : @"none";
        }
        cell.textLabel.text = @"Side Button Action";
        cell.imageView.image = oneios_symbol(@"pencil.tip", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemTealColor;
        if (!connected) {
            cell.detailTextLabel.text = @"Waiting for host";
            cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else if (!available) {
            cell.detailTextLabel.text = @"Unavailable";
            cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else {
            cell.detailTextLabel.text = oneios_pen_action_label(action);
            cell.detailTextLabel.textColor = [action isEqualToString:@"none"]
                ? UIColor.secondaryLabelColor : UIColor.systemTealColor;
        }
        cell.selectionStyle = (available && !_penRequestID)
            ? UITableViewCellSelectionStyleDefault : UITableViewCellSelectionStyleNone;
        return cell;
    }

    /* Section 4: Session Actions */
    static NSString *const kActionId = @"ActionCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kActionId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kActionId];
        cell.textLabel.font = oneios_font(UIFontTextStyleBody);
        cell.textLabel.adjustsFontForContentSizeCategory = YES;
    }
    if (indexPath.row == 0) {
        cell.textLabel.text = @"Restart OneiOS";
        cell.textLabel.textColor = UIColor.systemOrangeColor;
        cell.imageView.image = oneios_symbol(@"arrow.clockwise.circle.fill", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemOrangeColor;
    } else if (indexPath.row == 1) {
        cell.textLabel.text = @"Return to One UI";
        cell.textLabel.textColor = UIColor.systemRedColor;
        cell.imageView.image = oneios_symbol(@"arrow.uturn.backward.circle.fill", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemRedColor;
    } else {
        cell.textLabel.text = @"Import Saved Wi-Fi (Opt-In)";
        cell.textLabel.textColor = UIColor.systemBlueColor;
        cell.imageView.image = oneios_symbol(@"wifi", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemBlueColor;
    }
    return cell;
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView;
    if (indexPath.section == 2 || indexPath.section == 3 || indexPath.section == 4) return 50.0;
    return UITableViewAutomaticDimension;
}

#pragma mark - UITableViewDelegate

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 3) {
        NSDictionary *snap = [OneiOSTelemetryStore sharedStore].snapshot;
        BOOL connected = [OneiOSTelemetryStore sharedStore].hostConnected && snap != nil;
        NSDictionary *pen = as_dict(snap[@"pen_button"]);
        BOOL available = connected && pen != nil && [as_number(pen[@"available"]) boolValue];
        if (!available || _penRequestID) return;
        UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
        [self promptPenButtonActionFromCell:cell];
        return;
    }
    if (indexPath.section != 4) return;
    if (indexPath.row == 0) {
        [self promptRestartOneiOS];
    } else if (indexPath.row == 1) {
        [self promptReturnToOneUI];
    } else if (indexPath.row == 2) {
        [self promptImportWifi];
    }
}

- (void)updateActionFooter:(NSString *)msg {
    _actionStatusText = msg ?: @"";
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:4]
                  withRowAnimation:UITableViewRowAnimationNone];
}

- (void)updateVisiblePrivacyCells {
    NSDictionary *snap = [OneiOSTelemetryStore sharedStore].snapshot;
    BOOL connected = [OneiOSTelemetryStore sharedStore].hostConnected && snap != nil;
    NSDictionary *privacy = as_dict(snap[@"privacy_display"]);
    BOOL available = connected && privacy != nil && [as_number(privacy[@"available"]) boolValue];
    BOOL enabled = _privacyEnablePending ? _privacyEnableValue
                                         : (available && [as_number(privacy[@"enabled"]) boolValue]);
    BOOL maximum = _privacyLevelPending ? _privacyLevelValue
                                        : (available && [as_number(privacy[@"level"]) integerValue] != 0);

    UITableViewCell *enableCell = [self.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2]];
    if (enableCell) {
        UISwitch *toggle = (UISwitch *)enableCell.accessoryView;
        toggle.on = enabled;
        toggle.enabled = available && !_privacyRequestID;
        if (!connected) {
            enableCell.detailTextLabel.text = @"Waiting for host";
            enableCell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else if (!available) {
            enableCell.detailTextLabel.text = @"Unavailable";
            enableCell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else {
            enableCell.detailTextLabel.text = enabled ? @"On" : @"Off";
            enableCell.detailTextLabel.textColor = enabled ? UIColor.systemIndigoColor : UIColor.secondaryLabelColor;
        }
    }

    UITableViewCell *levelCell = [self.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:2]];
    if (levelCell) {
        UISwitch *toggle = (UISwitch *)levelCell.accessoryView;
        toggle.on = maximum;
        toggle.enabled = available && !_privacyRequestID;
        if (!connected) {
            levelCell.detailTextLabel.text = @"Waiting for host";
            levelCell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else if (!available) {
            levelCell.detailTextLabel.text = @"Unavailable";
            levelCell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        } else {
            levelCell.detailTextLabel.text = maximum ? @"On" : @"Off";
            levelCell.detailTextLabel.textColor = maximum ? UIColor.systemPurpleColor : UIColor.secondaryLabelColor;
        }
    }
}

- (void)finishPrivacyRequest:(NSString *)requestID error:(NSString *)error {
    if (![_privacyRequestID isEqualToString:requestID]) return;
    _privacyRequestID = nil;
    _privacyEnablePending = NO;
    _privacyLevelPending = NO;
    _privacyError = error;
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:2] withRowAnimation:UITableViewRowAnimationNone];
    [[OneiOSTelemetryStore sharedStore] refreshNow];
}

// Reuse the telemetry tick while a request is outstanding. A previous reply can
// remain on disk even after the next request has been delivered.
- (void)checkPrivacyReply {
    NSString *requestID = _privacyRequestID;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *path = [oneios_active_run_dir() stringByAppendingPathComponent:@"privacy_display.response.json"];
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data.length) return;
        NSDictionary *reply = as_dict([NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]);
        if (![requestID isEqualToString:as_string(reply[@"request_id"])]) return;
        NSString *error = [as_number(reply[@"ok"]) boolValue] ? nil :
            (as_string(reply[@"message"]) ?: @"Privacy Display update failed.");
        dispatch_async(dispatch_get_main_queue(), ^{
            [self finishPrivacyRequest:requestID error:error];
        });
    });
}

- (void)sendPrivacyRequestWithEnable:(NSNumber *)enable level:(NSNumber *)level {
    if (_privacyRequestID) return;
    NSString *requestID = NSUUID.UUID.UUIDString;
    _privacyRequestID = requestID;
    _privacyError = nil;
    _privacyEnablePending = enable != nil;
    _privacyEnableValue = enable.boolValue;
    _privacyLevelPending = level != nil;
    _privacyLevelValue = level.boolValue;
    [self updateVisiblePrivacyCells];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *error = oneios_trigger_privacy_display(enable, level, requestID);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) {
                [self finishPrivacyRequest:requestID error:error];
                return;
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                [self finishPrivacyRequest:requestID error:@"Host did not confirm the Privacy Display update."];
            });
        });
    });
}

- (void)onPrivacyEnableChanged:(UISwitch *)sender {
    [self sendPrivacyRequestWithEnable:@(sender.on) level:nil];
}

- (void)onPrivacyMaximumChanged:(UISwitch *)sender {
    [self sendPrivacyRequestWithEnable:nil level:@(sender.on ? 1 : 0)];
}

- (void)finishPenRequest:(NSString *)requestID error:(NSString *)error {
    if (![_penRequestID isEqualToString:requestID]) return;
    _penRequestID = nil;
    _penPendingAction = nil;
    _penError = error;
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:3] withRowAnimation:UITableViewRowAnimationNone];
    [[OneiOSTelemetryStore sharedStore] refreshNow];
}

- (void)checkPenReply {
    NSString *requestID = _penRequestID;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *path = [oneios_active_run_dir() stringByAppendingPathComponent:@"pen_button.response.json"];
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data.length) return;
        NSDictionary *reply = as_dict([NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]);
        if (![requestID isEqualToString:as_string(reply[@"request_id"])]) return;
        NSString *error = [as_number(reply[@"ok"]) boolValue] ? nil :
            (as_string(reply[@"message"]) ?: @"S Pen action update failed.");
        dispatch_async(dispatch_get_main_queue(), ^{
            [self finishPenRequest:requestID error:error];
        });
    });
}

- (void)sendPenButtonRequest:(NSString *)mapping {
    if (_penRequestID || !mapping.length) return;
    NSString *requestID = NSUUID.UUID.UUIDString;
    _penRequestID = requestID;
    _penPendingAction = mapping;
    _penError = nil;
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:3] withRowAnimation:UITableViewRowAnimationNone];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *error = oneios_trigger_pen_button(mapping, requestID);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) {
                [self finishPenRequest:requestID error:error];
                return;
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                [self finishPenRequest:requestID error:@"Host did not confirm the S Pen action update."];
            });
        });
    });
}

- (void)promptPenButtonActionFromCell:(UITableViewCell *)sourceCell {
    UIAlertController *sheet = [UIAlertController
        alertControllerWithTitle:@"S Pen Side Button"
                         message:@"Choose what pressing the S Pen side button does in iOS."
                  preferredStyle:UIAlertControllerStyleActionSheet];
    NSArray<NSArray<NSString *> *> *choices = @[
        @[ @"none", @"Off" ],
        @[ @"action_button", @"Action Button" ],
        @[ @"media_play_pause", @"Play/Pause" ],
        @[ @"media_next", @"Next Track" ],
        @[ @"media_previous", @"Previous Track" ],
        @[ @"volume_up", @"Volume Up" ],
        @[ @"volume_down", @"Volume Down" ],
        @[ @"mute", @"Mute/Unmute" ],
    ];
    __weak typeof(self) weakSelf = self;
    for (NSArray<NSString *> *choice in choices) {
        NSString *mapping = choice[0];
        [sheet addAction:[UIAlertAction actionWithTitle:choice[1]
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
            (void)action;
            [weakSelf sendPenButtonRequest:mapping];
        }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    UIPopoverPresentationController *popover = sheet.popoverPresentationController;
    if (popover) {
        popover.sourceView = sourceCell ?: self.view;
        popover.sourceRect = sourceCell ? sourceCell.bounds : self.view.bounds;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

- (void)promptRestartOneiOS {
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Restart OneiOS"
                         message:@"Restart iOS in place without returning to Android (One UI)?"
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Restart"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                                    NSString *msg = oneios_trigger_restart_oneios();
                                                    dispatch_async(dispatch_get_main_queue(), ^{
                                                        [weakSelf updateActionFooter:msg];
                                                    });
                                                });
                                            }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)promptReturnToOneUI {
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Return to One UI"
                         message:@"End the active iOS display takeover and return cleanly to Android (One UI)?"
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Return to One UI"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                                    NSString *msg = oneios_trigger_return_to_oneui();
                                                    dispatch_async(dispatch_get_main_queue(), ^{
                                                        [weakSelf updateActionFooter:msg];
                                                    });
                                                });
                                            }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)promptImportWifi {
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Import Saved Wi-Fi"
                         message:@"Request the OneiOS host bridge to import saved Android Wi-Fi networks into iOS? This is strictly opt-in."
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Import"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                                    NSString *msg = oneios_trigger_import_wifi();
                                                    dispatch_async(dispatch_get_main_queue(), ^{
                                                        [weakSelf updateActionFooter:msg];
                                                    });
                                                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(350 * NSEC_PER_MSEC)),
                                                                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                                                                       NSString *respPath = oneios_resolve_read_path(kOneiOSImportWifiRespFile);
                                                                       NSData *resp = [NSData dataWithContentsOfFile:respPath];
                                                                       if (resp.length > 0) {
                                                                           NSDictionary *d = as_dict([NSJSONSerialization JSONObjectWithData:resp options:0 error:nil]);
                                                                           NSString *hostMsg = as_string(d[@"message"]);
                                                                           if (hostMsg.length > 0) {
                                                                               dispatch_async(dispatch_get_main_queue(), ^{
                                                                                   [weakSelf updateActionFooter:hostMsg];
                                                                               });
                                                                           }
                                                                       }
                                                                   });
                                                });
                                            }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end

/* -------------------------------------------------------------------------- */
/* CoreGraphics Sparkline View (Thermals Tab, Semantic Adaptive Colors)       */
/* -------------------------------------------------------------------------- */

@interface OneiOSSparklineView : UIView
@property(nonatomic, copy) NSArray<NSNumber *> *socSamples;
@property(nonatomic, copy) NSArray<NSNumber *> *caseSamples;
@property(nonatomic, copy) NSArray<NSNumber *> *batterySamples;
@end

@implementation OneiOSSparklineView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = UIColor.tertiarySystemFillColor;
        self.layer.cornerRadius = 12.0;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.masksToBounds = YES;
        self.contentMode = UIViewContentModeRedraw;
    }
    return self;
}

- (void)drawSeries:(NSArray<NSNumber *> *)samples
         inContext:(CGContextRef)ctx
              rect:(CGRect)plot
              minV:(double)minV
              maxV:(double)maxV
             color:(UIColor *)color {
    if (samples.count < 2) return;
    CGContextSaveGState(ctx);
    CGContextSetStrokeColorWithColor(ctx, color.CGColor);
    CGContextSetLineWidth(ctx, 2.25);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextSetLineCap(ctx, kCGLineCapRound);

    double span = fmax(maxV - minV, 1.0);
    NSUInteger count = samples.count;
    for (NSUInteger i = 0; i < count; i++) {
        double v = samples[i].doubleValue;
        CGFloat x = plot.origin.x + (CGFloat)i / (CGFloat)(count - 1) * plot.size.width;
        double norm = fmin(fmax((v - minV) / span, 0.0), 1.0);
        CGFloat y = CGRectGetMaxY(plot) - (CGFloat)norm * plot.size.height;
        if (i == 0) {
            CGContextMoveToPoint(ctx, x, y);
        } else {
            CGContextAddLineToPoint(ctx, x, y);
        }
    }
    CGContextStrokePath(ctx);
    CGContextRestoreGState(ctx);
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    CGRect plot = CGRectInset(rect, 12.0, 14.0);
    if (plot.size.width <= 4.0 || plot.size.height <= 4.0) return;

    double minV = 25.0;
    double maxV = 65.0;
    NSArray<NSArray<NSNumber *> *> *all = @[
        self.socSamples ?: @[],
        self.caseSamples ?: @[],
        self.batterySamples ?: @[],
    ];
    for (NSArray<NSNumber *> *series in all) {
        for (NSNumber *n in series) {
            double v = n.doubleValue;
            if (isfinite(v)) {
                if (v < minV) minV = floor(v - 2.0);
                if (v > maxV) maxV = ceil(v + 4.0);
            }
        }
    }

    /* Dashed thermal threshold guides (43 C Warm, 46 C Hot, 49 C Critical) */
    const double guides[3] = { 43.0, 46.0, 49.0 };
    UIColor *guideColors[3] = {
        [UIColor.systemYellowColor colorWithAlphaComponent:0.55],
        [UIColor.systemOrangeColor colorWithAlphaComponent:0.60],
        [UIColor.systemRedColor colorWithAlphaComponent:0.65],
    };
    double span = fmax(maxV - minV, 1.0);
    CGFloat dash[2] = { 4.0, 4.0 };
    for (int i = 0; i < 3; i++) {
        double norm = (guides[i] - minV) / span;
        if (norm < 0.0 || norm > 1.0) continue;
        CGFloat y = CGRectGetMaxY(plot) - (CGFloat)norm * plot.size.height;
        CGContextSaveGState(ctx);
        CGContextSetStrokeColorWithColor(ctx, guideColors[i].CGColor);
        CGContextSetLineWidth(ctx, 1.0);
        CGContextSetLineDash(ctx, 0.0, dash, 2);
        CGContextMoveToPoint(ctx, plot.origin.x, y);
        CGContextAddLineToPoint(ctx, CGRectGetMaxX(plot), y);
        CGContextStrokePath(ctx);
        CGContextRestoreGState(ctx);
    }

    [self drawSeries:self.socSamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:UIColor.systemBlueColor];
    [self drawSeries:self.caseSamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:UIColor.systemOrangeColor];
    [self drawSeries:self.batterySamples
           inContext:ctx
                rect:plot
                minV:minV
                maxV:maxV
               color:UIColor.systemGreenColor];
}

@end

/* -------------------------------------------------------------------------- */
/* Progress Meter Cell (Thermals Tab: CPU Clusters, GPU, RAM)                 */
/* -------------------------------------------------------------------------- */

@interface OneiOSMeterCell : UITableViewCell
@property(nonatomic, strong, readonly) UILabel *titleLabel;
@property(nonatomic, strong, readonly) UILabel *valueLabel;
@property(nonatomic, strong, readonly) UIProgressView *progressView;
@end

@implementation OneiOSMeterCell

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString *)reuseIdentifier {
    self = [super initWithStyle:style reuseIdentifier:reuseIdentifier];
    if (self) {
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _titleLabel = [[UILabel alloc] init];
        _titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _titleLabel.font = oneios_font(UIFontTextStyleBody);
        _titleLabel.textColor = UIColor.labelColor;
        _titleLabel.adjustsFontForContentSizeCategory = YES;

        _valueLabel = [[UILabel alloc] init];
        _valueLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _valueLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 14.0, UIFontWeightMedium);
        _valueLabel.textColor = UIColor.secondaryLabelColor;
        _valueLabel.textAlignment = NSTextAlignmentRight;
        _valueLabel.adjustsFontForContentSizeCategory = YES;

        _progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
        _progressView.translatesAutoresizingMaskIntoConstraints = NO;
        _progressView.trackTintColor = UIColor.quaternarySystemFillColor;

        [self.contentView addSubview:_titleLabel];
        [self.contentView addSubview:_valueLabel];
        [self.contentView addSubview:_progressView];

        [NSLayoutConstraint activateConstraints:@[
            [_titleLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:10.0],
            [_titleLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],

            [_valueLabel.centerYAnchor constraintEqualToAnchor:_titleLabel.centerYAnchor],
            [_valueLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:_titleLabel.trailingAnchor constant:8.0],
            [_valueLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16.0],

            [_progressView.topAnchor constraintEqualToAnchor:_titleLabel.bottomAnchor constant:8.0],
            [_progressView.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],
            [_progressView.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16.0],
            [_progressView.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-12.0],
        ]];
    }
    return self;
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 2: Thermals (iOS 27 HIG InsetGrouped)                                  */
/* -------------------------------------------------------------------------- */

@interface OneiOSThermalsViewController : UITableViewController
@end

@implementation OneiOSThermalsViewController {
    OneiOSSparklineView *_sparkline;
}

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        self.title = @"Thermals";
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.tableView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 52.0;

    _sparkline = [[OneiOSSparklineView alloc] initWithFrame:CGRectZero];
    _sparkline.translatesAutoresizingMaskIntoConstraints = NO;

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onTelemetryUpdated)
                                                 name:kOneiOSTelemetryUpdatedNotification
                                               object:nil];
    [self onTelemetryUpdated];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onTelemetryUpdated {
    OneiOSTelemetryStore *store = [OneiOSTelemetryStore sharedStore];
    _sparkline.socSamples = store.socHistory;
    _sparkline.caseSamples = store.caseHistory;
    _sparkline.batterySamples = store.batteryHistory;
    [_sparkline setNeedsDisplay];
    if (!self.tableView.isDragging && !self.tableView.isDecelerating) {
        [self.tableView reloadData];
    }
}

- (NSArray *)currentClusters {
    NSDictionary *snap = [OneiOSTelemetryStore sharedStore].snapshot;
    NSDictionary *cpu = as_dict(snap[@"cpu"]);
    return as_array(cpu[@"clusters"]) ?: @[];
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return 5; /* State, SoC, Case, Battery, Sparkline */
        case 1: return 1 + (NSInteger)MAX((NSUInteger)1, [self currentClusters].count); /* Total + clusters */
        case 2: return 3; /* GPU, RAM, Swap */
        default: return 0;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return @"Temperature Sensors";
        case 1: return @"CPU Clusters";
        case 2: return @"GPU & Memory";
        default: return nil;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section == 0) {
        return @"Sparkline: Blue = SoC, Orange = Case, Green = Battery. Guides at 43, 46, and 49 °C.";
    }
    if (section == 2) {
        return @"iOS RAM is pinned in host memory with zero swap-out.";
    }
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    OneiOSTelemetryStore *store = [OneiOSTelemetryStore sharedStore];
    NSDictionary *snap = store.snapshot;
    BOOL connected = store.hostConnected && snap != nil;

    if (indexPath.section == 0) {
        if (indexPath.row == 4) {
            static NSString *const kSparkId = @"SparklineCell";
            UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kSparkId];
            if (!cell) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kSparkId];
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
            }
            if (_sparkline.superview != cell.contentView) {
                [_sparkline removeFromSuperview];
                [cell.contentView addSubview:_sparkline];
                [NSLayoutConstraint activateConstraints:@[
                    [_sparkline.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:12.0],
                    [_sparkline.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-12.0],
                    [_sparkline.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16.0],
                    [_sparkline.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16.0],
                    [_sparkline.heightAnchor constraintEqualToConstant:136.0],
                ]];
            }
            return cell;
        }

        static NSString *const kThId = @"ThermalRowCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kThId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kThId];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
            cell.detailTextLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 15.0, UIFontWeightMedium);
            cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
        }
        NSDictionary *th = as_dict(snap[@"thermal"]);
        double v = 0.0;
        switch (indexPath.row) {
            case 0: {
                NSString *st = connected ? (as_string(th[@"state"]) ?: @"unknown") : @"unknown";
                UIColor *col = oneios_color_for_thermal_state(st);
                cell.textLabel.text = @"Thermal Pressure";
                cell.detailTextLabel.text = oneios_pretty_state(st);
                cell.detailTextLabel.textColor = col;
                cell.imageView.image = oneios_symbol(@"thermometer.medium", UIImageSymbolScaleMedium);
                cell.imageView.tintColor = col;
                break;
            }
            case 1: {
                cell.textLabel.text = @"SoC Junction";
                cell.detailTextLabel.text = (connected && get_double(th, @"soc_c", &v))
                    ? [NSString stringWithFormat:@"%.1f °C", v] : @"-- °C";
                cell.detailTextLabel.textColor = UIColor.systemBlueColor;
                cell.imageView.image = oneios_symbol(@"flame.fill", UIImageSymbolScaleMedium);
                cell.imageView.tintColor = UIColor.systemBlueColor;
                break;
            }
            case 2: {
                cell.textLabel.text = @"Case / Skin";
                cell.detailTextLabel.text = (connected && get_double(th, @"case_c", &v))
                    ? [NSString stringWithFormat:@"%.1f °C", v] : @"-- °C";
                cell.detailTextLabel.textColor = UIColor.systemOrangeColor;
                cell.imageView.image = oneios_symbol(@"iphone.gen3", UIImageSymbolScaleMedium);
                cell.imageView.tintColor = UIColor.systemOrangeColor;
                break;
            }
            case 3: {
                double pct = 0.0, ma = 0.0;
                BOOL hasC = connected && get_double(th, @"battery_c", &v);
                BOOL hasP = connected && get_double(th, @"battery_pct", &pct);
                BOOL hasM = connected && get_double(th, @"battery_ma", &ma);
                NSMutableArray<NSString *> *parts = [NSMutableArray array];
                if (hasC) [parts addObject:[NSString stringWithFormat:@"%.1f °C", v]];
                if (hasP) [parts addObject:[NSString stringWithFormat:@"%.0f%%", pct]];
                if (hasM) [parts addObject:[NSString stringWithFormat:@"%.0f mA", ma]];
                cell.textLabel.text = @"Battery";
                cell.detailTextLabel.text = parts.count ? [parts componentsJoinedByString:@" · "] : @"-- °C";
                cell.detailTextLabel.textColor = UIColor.systemGreenColor;
                cell.imageView.image = oneios_symbol(@"battery.100percent", UIImageSymbolScaleMedium);
                cell.imageView.tintColor = UIColor.systemGreenColor;
                break;
            }
            default:
                break;
        }
        return cell;
    }

    if (indexPath.section == 1) {
        NSDictionary *cpu = as_dict(snap[@"cpu"]);
        if (indexPath.row == 0) {
            static NSString *const kCpuTotId = @"CpuTotalCell";
            UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kCpuTotId];
            if (!cell) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kCpuTotId];
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
                cell.textLabel.font = oneios_font(UIFontTextStyleBody);
                cell.textLabel.adjustsFontForContentSizeCategory = YES;
                cell.detailTextLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 15.0, UIFontWeightSemibold);
                cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
            }
            double total = 0.0;
            cell.textLabel.text = @"Total CPU Utilization";
            cell.detailTextLabel.text = (connected && get_double(cpu, @"total_pct", &total))
                ? [NSString stringWithFormat:@"%.1f%%", total] : @"--%";
            cell.detailTextLabel.textColor = UIColor.labelColor;
            cell.imageView.image = oneios_symbol(@"cpu", UIImageSymbolScaleMedium);
            cell.imageView.tintColor = UIColor.systemBlueColor;
            return cell;
        }

        NSArray *clusters = [self currentClusters];
        if (clusters.count == 0) {
            static NSString *const kEmptyId = @"EmptyClusterCell";
            UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kEmptyId];
            if (!cell) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kEmptyId];
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
                cell.textLabel.font = oneios_font(UIFontTextStyleSubheadline);
                cell.textLabel.textColor = UIColor.secondaryLabelColor;
            }
            cell.textLabel.text = @"Waiting for per-cluster CPU telemetry...";
            return cell;
        }

        static NSString *const kClusterId = @"ClusterMeterCell";
        OneiOSMeterCell *cell = (OneiOSMeterCell *)[tableView dequeueReusableCellWithIdentifier:kClusterId];
        if (!cell) {
            cell = [[OneiOSMeterCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kClusterId];
        }
        NSDictionary *c = as_dict(clusters[(NSUInteger)(indexPath.row - 1)]);
        NSString *cname = as_string(c[@"name"]) ?: @"cpu";
        double busy = 0.0, freq = 0.0, maxF = 0.0;
        BOOL hasBusy = get_double(c, @"busy_pct", &busy);
        BOOL hasFreq = get_double(c, @"freq_mhz", &freq);
        BOOL hasMax = get_double(c, @"max_mhz", &maxF);
        cell.titleLabel.text = cname;
        cell.valueLabel.text = [NSString stringWithFormat:@"%@ · %@%@",
                                                          hasBusy ? [NSString stringWithFormat:@"%.1f%%", busy] : @"--%",
                                                          hasFreq ? [NSString stringWithFormat:@"%.0f", freq] : @"--",
                                                          hasMax ? [NSString stringWithFormat:@"/%.0f MHz", maxF] : @" MHz"];
        cell.progressView.tintColor = UIColor.systemBlueColor;
        cell.progressView.progress = hasBusy ? (float)fmin(fmax(busy / 100.0, 0.0), 1.0) : 0.0f;
        return cell;
    }

    /* Section 2: GPU & Memory */
    if (indexPath.row == 0 || indexPath.row == 1) {
        static NSString *const kGmMeterId = @"GpuMemMeterCell";
        OneiOSMeterCell *cell = (OneiOSMeterCell *)[tableView dequeueReusableCellWithIdentifier:kGmMeterId];
        if (!cell) {
            cell = [[OneiOSMeterCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kGmMeterId];
        }
        if (indexPath.row == 0) {
            NSDictionary *gpu = as_dict(snap[@"gpu"]);
            double gFreq = 0.0, gMax = 0.0, gBusy = 0.0;
            BOOL hasF = connected && get_double(gpu, @"freq_mhz", &gFreq);
            BOOL hasM = connected && get_double(gpu, @"max_mhz", &gMax);
            BOOL hasB = connected && get_double(gpu, @"busy_pct", &gBusy);
            cell.titleLabel.text = @"Adreno GPU";
            cell.valueLabel.text = [NSString stringWithFormat:@"%@%@ (%@)",
                                                              hasF ? [NSString stringWithFormat:@"%.0f", gFreq] : @"--",
                                                              hasM ? [NSString stringWithFormat:@"/%.0f MHz", gMax] : @" MHz",
                                                              hasB ? [NSString stringWithFormat:@"%.0f%%", gBusy] : @"--%"];
            cell.progressView.tintColor = UIColor.systemIndigoColor;
            cell.progressView.progress = hasB ? (float)fmin(fmax(gBusy / 100.0, 0.0), 1.0) : 0.0f;
        } else {
            NSDictionary *mem = as_dict(snap[@"memory"]);
            double used = 0.0, total = 0.0;
            BOOL hasU = connected && get_double(mem, @"used_mib", &used);
            BOOL hasT = connected && get_double(mem, @"total_mib", &total);
            cell.titleLabel.text = @"System RAM";
            cell.valueLabel.text = [NSString stringWithFormat:@"%@ / %@ MiB",
                                                              hasU ? [NSString stringWithFormat:@"%.0f", used] : @"--",
                                                              hasT ? [NSString stringWithFormat:@"%.0f", total] : @"--"];
            cell.progressView.tintColor = UIColor.systemBlueColor;
            cell.progressView.progress = (hasU && hasT && total > 0.0)
                ? (float)fmin(fmax(used / total, 0.0), 1.0) : 0.0f;
        }
        return cell;
    }

    static NSString *const kSwapId = @"SwapCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kSwapId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:kSwapId];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.font = oneios_font(UIFontTextStyleBody);
        cell.textLabel.adjustsFontForContentSizeCategory = YES;
        cell.detailTextLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 14.0, UIFontWeightMedium);
        cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    }
    NSDictionary *mem = as_dict(snap[@"memory"]);
    double swap = 0.0;
    BOOL hasS = connected && get_double(mem, @"swap_out_kib_s", &swap);
    double swVal = hasS ? swap : 0.0;
    cell.textLabel.text = @"Swap Out";
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%.0f KiB/s%@",
                                                           swVal, swVal <= 0.1 ? @" (Locked)" : @" (Active)"];
    cell.detailTextLabel.textColor = swVal <= 0.1 ? UIColor.systemGreenColor : UIColor.systemOrangeColor;
    cell.imageView.image = oneios_symbol(@"lock.fill", UIImageSymbolScaleMedium);
    cell.imageView.tintColor = swVal <= 0.1 ? UIColor.systemGreenColor : UIColor.systemOrangeColor;
    return cell;
}

@end

/* -------------------------------------------------------------------------- */
/* Ultra Island Geometry Math + Live Bezel Preview View (Island Tab)          */
/* -------------------------------------------------------------------------- */

typedef struct {
    double width;
    double height;
    double top;
    BOOL visible;
} OneiOSIslandPreviewMetrics;

static OneiOSIslandPreviewMetrics oneios_compute_island_preview(NSString *mode,
                                                                double topOffsetPt,
                                                                double compactScale,
                                                                BOOL hideActive,
                                                                BOOL previewActive) {
    /* Exact S24 Ultra 480x1040 pt geometry matching userland/ultra-island/ultra_island_geometry.c */
    const double stockW = 126.0;
    const double stockH = 37.0;
    const double stockY = 11.0;
    const double activeW = 248.0;
    const double activeH = 52.0;
    const double lensY = 6.7;
    const double lensD = 23.0;

    if ([mode isEqualToString:@"standard"]) {
        return (OneiOSIslandPreviewMetrics){
            previewActive ? activeW : stockW,
            previewActive ? activeH : stockH,
            stockY,
            YES,
        };
    }
    if ([mode isEqualToString:@"off"]) {
        BOOL visible = previewActive && !hideActive;
        return (OneiOSIslandPreviewMetrics){
            previewActive ? activeW : stockW,
            previewActive ? activeH : stockH,
            stockY,
            visible,
        };
    }
    /* punch_dot */
    if (previewActive && !hideActive) {
        return (OneiOSIslandPreviewMetrics){ activeW, activeH, stockY, YES };
    }
    double scale = fmin(fmax(compactScale, 0.30), 1.0);
    double top = fmin(fmax(stockY + topOffsetPt, 0.0), lensY);
    double h = fmax((previewActive ? activeH : stockH) * scale, fmax(24.0, lensY + lensD - top));
    double w = fmin(fmax((previewActive ? activeW : stockW) * scale, h), 480.0);
    return (OneiOSIslandPreviewMetrics){ w, h, top, YES };
}

@interface OneiOSIslandPreviewView : UIView
@property(nonatomic, copy) NSString *mode;
@property(nonatomic, assign) double topOffsetPt;
@property(nonatomic, assign) double compactScale;
@property(nonatomic, assign) BOOL hideActive;
@property(nonatomic, assign) BOOL previewActive;
@end

@implementation OneiOSIslandPreviewView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.opaque = NO;
        self.backgroundColor = UIColor.clearColor;
        self.contentMode = UIViewContentModeRedraw;
        _mode = @"punch_dot";
        _topOffsetPt = kUltraDefaultTopOffset;
        _compactScale = kUltraDefaultCompactScale;
        _hideActive = NO;
        _previewActive = NO;
    }
    return self;
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    /* Draw realistic Galaxy S24 Ultra top screen bezel */
    CGRect bezel = CGRectInset(rect, 6.0, 4.0);
    if (bezel.size.width < 120.0 || bezel.size.height < 64.0) return;

    CGFloat outerRadius = 26.0;
    UIBezierPath *bezelPath = [UIBezierPath bezierPathWithRoundedRect:bezel
                                                    byRoundingCorners:(UIRectCornerTopLeft | UIRectCornerTopRight)
                                                          cornerRadii:CGSizeMake(outerRadius, outerRadius)];

    CGContextSaveGState(ctx);
    [bezelPath addClip];

    /* Soft wallpaper gradient inside simulated S24 Ultra top screen */
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGFloat locs[3] = { 0.0, 0.55, 1.0 };
    NSArray *colors = @[
        (id)[UIColor colorWithRed:0.12 green:0.24 blue:0.46 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.17 green:0.35 blue:0.60 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.25 green:0.46 blue:0.68 alpha:1.0].CGColor,
    ];
    CGGradientRef grad = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)colors, locs);
    CGContextDrawLinearGradient(ctx, grad, CGPointMake(CGRectGetMidX(bezel), CGRectGetMinY(bezel)),
                                CGPointMake(CGRectGetMidX(bezel), CGRectGetMaxY(bezel)), 0);
    CGGradientRelease(grad);
    CGColorSpaceRelease(cs);

    /* Scale S24 Ultra 480 pt width cleanly into bezel width */
    CGFloat screenScale = bezel.size.width / 480.0;
    CGFloat cx = CGRectGetMidX(bezel);
    CGFloat topOrigin = CGRectGetMinY(bezel);

    /* Status bar time "9:41" on left and indicators on right */
    NSDictionary *sbAttrs = @{
        NSFontAttributeName : [UIFont monospacedDigitSystemFontOfSize:13.0 weight:UIFontWeightSemibold],
        NSForegroundColorAttributeName : [UIColor colorWithWhite:1.0 alpha:0.92],
    };
    [@"9:41" drawAtPoint:CGPointMake(CGRectGetMinX(bezel) + 22.0, topOrigin + 10.0) withAttributes:sbAttrs];
    [@"5G  100%" drawAtPoint:CGPointMake(CGRectGetMaxX(bezel) - 74.0, topOrigin + 10.0) withAttributes:sbAttrs];

    /* Compute real island geometry */
    OneiOSIslandPreviewMetrics m = oneios_compute_island_preview(self.mode,
                                                                 self.topOffsetPt,
                                                                 self.compactScale,
                                                                 self.hideActive,
                                                                 self.previewActive);

    /* Draw Dynamic Island pill */
    if (m.visible) {
        CGFloat pw = (CGFloat)(m.width * screenScale);
        CGFloat ph = (CGFloat)(m.height * screenScale);
        CGFloat py = topOrigin + (CGFloat)(m.top * screenScale);
        CGRect pillRect = CGRectMake(cx - pw * 0.5, py, pw, ph);
        UIBezierPath *pill = [UIBezierPath bezierPathWithRoundedRect:pillRect cornerRadius:ph * 0.5];
        [[UIColor blackColor] setFill];
        [pill fill];

        /* Subtle specular rim */
        [[UIColor colorWithWhite:1.0 alpha:0.18] setStroke];
        pill.lineWidth = 0.75;
        [pill stroke];

        /* Active Live Activity preview indicators inside expanded pill */
        if (self.previewActive && (!self.hideActive || [self.mode isEqualToString:@"standard"])) {
            CGRect dotL = CGRectMake(CGRectGetMinX(pillRect) + 10.0, CGRectGetMidY(pillRect) - 5.0, 10.0, 10.0);
            [UIColor.systemGreenColor setFill];
            [[UIBezierPath bezierPathWithOvalInRect:dotL] fill];

            CGRect barR = CGRectMake(CGRectGetMaxX(pillRect) - 34.0, CGRectGetMidY(pillRect) - 3.0, 22.0, 6.0);
            [[UIColor.systemBlueColor colorWithAlphaComponent:0.9] setFill];
            [[UIBezierPath bezierPathWithRoundedRect:barR cornerRadius:3.0] fill];
        }
    }

    /* Reference S24 Ultra physical camera punch-hole lens ring (23 pt @ y = 6.7 pt) */
    CGFloat holeDia = (CGFloat)(23.0 * screenScale);
    CGFloat holeTop = topOrigin + (CGFloat)(6.7 * screenScale);
    CGRect holeRect = CGRectMake(cx - holeDia * 0.5, holeTop, holeDia, holeDia);

    /* Subtle dark optical lens center */
    [[UIColor colorWithWhite:0.06 alpha:0.65] setFill];
    [[UIBezierPath bezierPathWithOvalInRect:CGRectInset(holeRect, 2.0, 2.0)] fill];

    /* Dashed reference cutout ring */
    UIBezierPath *holeRing = [UIBezierPath bezierPathWithOvalInRect:holeRect];
    [[UIColor colorWithWhite:1.0 alpha:0.62] setStroke];
    holeRing.lineWidth = 1.0;
    CGFloat dash[2] = { 3.0, 2.0 };
    [holeRing setLineDash:dash count:2 phase:0.0];
    [holeRing stroke];

    /* Small lens reflection highlight */
    CGRect glint = CGRectMake(cx - 2.5, holeTop + holeDia * 0.30, 3.0, 3.0);
    [[UIColor colorWithRed:0.45 green:0.72 blue:1.0 alpha:0.55] setFill];
    [[UIBezierPath bezierPathWithOvalInRect:glint] fill];

    CGContextRestoreGState(ctx);

    /* Outer titanium bezel stroke */
    [[UIColor colorWithWhite:0.55 alpha:0.45] setStroke];
    bezelPath.lineWidth = 1.5;
    [bezelPath stroke];
}

@end

/* -------------------------------------------------------------------------- */
/* Slider Cell (Island Tab: Top Offset & Compact Scale)                       */
/* -------------------------------------------------------------------------- */

@interface OneiOSSliderCell : UITableViewCell
@property(nonatomic, strong, readonly) UILabel *titleLabel;
@property(nonatomic, strong, readonly) UILabel *valueLabel;
@property(nonatomic, strong, readonly) UISlider *slider;
@end

@implementation OneiOSSliderCell

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString *)reuseIdentifier {
    self = [super initWithStyle:style reuseIdentifier:reuseIdentifier];
    if (self) {
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _titleLabel = [[UILabel alloc] init];
        _titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _titleLabel.font = oneios_font(UIFontTextStyleBody);
        _titleLabel.textColor = UIColor.labelColor;
        _titleLabel.adjustsFontForContentSizeCategory = YES;

        _valueLabel = [[UILabel alloc] init];
        _valueLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _valueLabel.font = oneios_mono_digit_font(UIFontTextStyleSubheadline, 14.0, UIFontWeightSemibold);
        _valueLabel.textColor = UIColor.systemBlueColor;
        _valueLabel.textAlignment = NSTextAlignmentRight;
        _valueLabel.adjustsFontForContentSizeCategory = YES;

        _slider = [[UISlider alloc] init];
        _slider.translatesAutoresizingMaskIntoConstraints = NO;
        _slider.continuous = YES;

        [self.contentView addSubview:_titleLabel];
        [self.contentView addSubview:_valueLabel];
        [self.contentView addSubview:_slider];

        [NSLayoutConstraint activateConstraints:@[
            [_titleLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:12.0],
            [_titleLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],

            [_valueLabel.centerYAnchor constraintEqualToAnchor:_titleLabel.centerYAnchor],
            [_valueLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:_titleLabel.trailingAnchor constant:8.0],
            [_valueLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16.0],

            [_slider.topAnchor constraintEqualToAnchor:_titleLabel.bottomAnchor constant:8.0],
            [_slider.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16.0],
            [_slider.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16.0],
            [_slider.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-12.0],
            [_slider.heightAnchor constraintGreaterThanOrEqualToConstant:34.0],
        ]];
    }
    return self;
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 3: Dynamic Island (iOS 27 HIG InsetGrouped + Live Glass Preview)       */
/* -------------------------------------------------------------------------- */

@interface OneiOSIslandViewController : UITableViewController
@end

@implementation OneiOSIslandViewController {
    UIView *_previewHeaderWrapper;
    OneiOSIslandPreviewView *_preview;
    UILabel *_geometryReadoutLabel;
    UISegmentedControl *_modeControl;
    UISwitch *_expandSwitch;
    UISwitch *_previewActiveSwitch;
    OneiOSSliderCell *_offsetCell;
    OneiOSSliderCell *_scaleCell;
    NSTimer *_previewSaveTimer;
    double _topOffset;
    double _compactScale;
    NSDictionary *_loadedPreferences;
    uint64_t _lastSaveStamp;
    int _appliedToken;
    NSString *_statusText;
}

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        self.title = @"Dynamic Island";
        _appliedToken = NOTIFY_TOKEN_INVALID;
    }
    return self;
}

- (void)loadView {
    OneiOSControlTableView *tv = [[OneiOSControlTableView alloc] initWithFrame:CGRectZero
                                                                         style:UITableViewStyleInsetGrouped];
    tv.delaysContentTouches = NO;
    tv.dataSource = self;
    tv.delegate = self;
    self.tableView = tv;
}

- (UIView *)buildPreviewHeaderView {
    UIView *wrapper = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 390.0, 178.0)];
    wrapper.backgroundColor = UIColor.clearColor;

    UIVisualEffectView *glass = oneios_glass_surface(nil, NO, 20.0);
    [wrapper addSubview:glass];

    UIStackView *vStack = [[UIStackView alloc] init];
    vStack.translatesAutoresizingMaskIntoConstraints = NO;
    vStack.axis = UILayoutConstraintAxisVertical;
    vStack.spacing = 10.0;
    [glass.contentView addSubview:vStack];

    _preview = [[OneiOSIslandPreviewView alloc] initWithFrame:CGRectZero];
    _preview.translatesAutoresizingMaskIntoConstraints = NO;
    [_preview.heightAnchor constraintEqualToConstant:104.0].active = YES;
    [vStack addArrangedSubview:_preview];

    _geometryReadoutLabel = [[UILabel alloc] init];
    _geometryReadoutLabel.font = oneios_mono_digit_font(UIFontTextStyleFootnote, 13.0, UIFontWeightMedium);
    _geometryReadoutLabel.textColor = UIColor.secondaryLabelColor;
    _geometryReadoutLabel.textAlignment = NSTextAlignmentCenter;
    _geometryReadoutLabel.adjustsFontForContentSizeCategory = YES;
    _geometryReadoutLabel.numberOfLines = 1;
    _geometryReadoutLabel.adjustsFontSizeToFitWidth = YES;
    _geometryReadoutLabel.minimumScaleFactor = 0.75;
    [vStack addArrangedSubview:_geometryReadoutLabel];

    [NSLayoutConstraint activateConstraints:@[
        [glass.topAnchor constraintEqualToAnchor:wrapper.topAnchor constant:8.0],
        [glass.bottomAnchor constraintEqualToAnchor:wrapper.bottomAnchor constant:-8.0],
        [glass.leadingAnchor constraintEqualToAnchor:wrapper.leadingAnchor constant:20.0],
        [glass.trailingAnchor constraintEqualToAnchor:wrapper.trailingAnchor constant:-20.0],

        [vStack.topAnchor constraintEqualToAnchor:glass.contentView.topAnchor constant:12.0],
        [vStack.bottomAnchor constraintEqualToAnchor:glass.contentView.bottomAnchor constant:-12.0],
        [vStack.leadingAnchor constraintEqualToAnchor:glass.contentView.leadingAnchor constant:12.0],
        [vStack.trailingAnchor constraintEqualToAnchor:glass.contentView.trailingAnchor constant:-12.0],
    ]];
    return wrapper;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.tableView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 52.0;

    _previewHeaderWrapper = [self buildPreviewHeaderView];
    self.tableView.tableHeaderView = _previewHeaderWrapper;

    /* Controls instantiated once and hosted cleanly in InsetGrouped cells */
    _modeControl = [[UISegmentedControl alloc] initWithItems:@[ @"Punch Dot", @"Off", @"Standard" ]];
    _modeControl.translatesAutoresizingMaskIntoConstraints = NO;
    _modeControl.selectedSegmentIndex = 0;
    [_modeControl addTarget:self action:@selector(onModeChanged) forControlEvents:UIControlEventValueChanged];

    _expandSwitch = [[UISwitch alloc] init];
    _expandSwitch.on = YES;
    [_expandSwitch addTarget:self action:@selector(onPrefsChangedImmediate) forControlEvents:UIControlEventValueChanged];

    _previewActiveSwitch = [[UISwitch alloc] init];
    _previewActiveSwitch.on = NO;
    [_previewActiveSwitch addTarget:self action:@selector(onPreviewToggleChanged) forControlEvents:UIControlEventValueChanged];

    _offsetCell = [[OneiOSSliderCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    _offsetCell.titleLabel.text = @"Top Offset";
    _offsetCell.slider.minimumValue = -11.0f;
    _offsetCell.slider.maximumValue = -4.3f;
    _offsetCell.slider.value = (float)kUltraDefaultTopOffset;
    [_offsetCell.slider addTarget:self action:@selector(onOffsetChanged:) forControlEvents:UIControlEventValueChanged];
    [_offsetCell.slider addTarget:self
                           action:@selector(onSliderTouchEnded)
                 forControlEvents:(UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel)];

    _scaleCell = [[OneiOSSliderCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    _scaleCell.titleLabel.text = @"Compact Scale";
    _scaleCell.slider.minimumValue = 0.30f;
    _scaleCell.slider.maximumValue = 1.00f;
    _scaleCell.slider.value = (float)kUltraDefaultCompactScale;
    [_scaleCell.slider addTarget:self action:@selector(onScaleChanged:) forControlEvents:UIControlEventValueChanged];
    [_scaleCell.slider addTarget:self
                          action:@selector(onSliderTouchEnded)
                forControlEvents:(UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel)];

    [self loadPreferences];
    __weak OneiOSIslandViewController *weakSelf = self;
    notify_register_dispatch(kOneiOSIslandAppliedName, &_appliedToken, dispatch_get_main_queue(), ^(int token) {
        OneiOSIslandViewController *controller = weakSelf;
        uint64_t stamp = 0;
        if (controller && notify_get_state(token, &stamp) == NOTIFY_STATUS_OK &&
            stamp && stamp == controller->_lastSaveStamp) {
            controller->_statusText = @"SpringBoard applied the layout.";
            [controller refreshStatusFooter];
        }
    });
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (_previewHeaderWrapper && self.tableView.bounds.size.width > 0.0) {
        CGFloat width = self.tableView.bounds.size.width;
        if (fabs(_previewHeaderWrapper.frame.size.width - width) > 0.5) {
            CGRect f = _previewHeaderWrapper.frame;
            f.size.width = width;
            _previewHeaderWrapper.frame = f;
            self.tableView.tableHeaderView = _previewHeaderWrapper;
        }
    }
}

- (void)dealloc {
    [_previewSaveTimer invalidate];
    if (_appliedToken != NOTIFY_TOKEN_INVALID)
        notify_cancel(_appliedToken);
}

- (NSString *)selectedModeString {
    switch (_modeControl.selectedSegmentIndex) {
        case 1: return @"off";
        case 2: return @"standard";
        default: return @"punch_dot";
    }
}

- (void)syncPreviewAndLabels {
    double offset = _topOffset;
    double scale = _compactScale;
    NSString *mode = [self selectedModeString];
    BOOL hideActive = !_expandSwitch.on;
    BOOL previewActive = _previewActiveSwitch.on;

    OneiOSIslandPreviewMetrics m = oneios_compute_island_preview(mode, offset, scale, hideActive, previewActive);

    _offsetCell.valueLabel.text = [NSString stringWithFormat:@"%+.1f pt", offset];
    _scaleCell.valueLabel.text = [NSString stringWithFormat:@"%.2fx · %.0f×%.0f pt", scale, m.width, m.height];

    BOOL compactEditable = [mode isEqualToString:@"punch_dot"];
    _expandSwitch.enabled = ![mode isEqualToString:@"standard"];
    _offsetCell.slider.enabled = compactEditable;
    _scaleCell.slider.enabled = compactEditable;
    _offsetCell.titleLabel.textColor = compactEditable ? UIColor.labelColor : UIColor.secondaryLabelColor;
    _scaleCell.titleLabel.textColor = compactEditable ? UIColor.labelColor : UIColor.secondaryLabelColor;

    _preview.mode = mode;
    _preview.topOffsetPt = offset;
    _preview.compactScale = scale;
    _preview.hideActive = hideActive;
    _preview.previewActive = previewActive;
    [_preview setNeedsDisplay];

    if (!m.visible) {
        _geometryReadoutLabel.text = previewActive
            ? @"Off · Active Live Activity hidden"
            : @"Off · Idle pill hidden (camera cutout visible)";
    } else if (previewActive) {
        _geometryReadoutLabel.text = [NSString stringWithFormat:@"Active Preview · %.0f × %.0f pt · y %.1f pt",
                                                                m.width, m.height, m.top];
    } else if ([mode isEqualToString:@"standard"]) {
        _geometryReadoutLabel.text = [NSString stringWithFormat:@"Standard · %.0f × %.0f pt · y %.1f pt",
                                                                m.width, m.height, m.top];
    } else {
        _geometryReadoutLabel.text = [NSString stringWithFormat:@"Punch Dot · %.0f × %.0f pt · y %.1f pt",
                                                                m.width, m.height, m.top];
    }
}

- (void)loadPreferences {
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:kOneiOSIslandPlistPath];
    _loadedPreferences = plist ?: @{};
    NSString *mode = as_string(plist[@"mode"]) ?: @"punch_dot";
    if ([mode isEqualToString:@"off"]) {
        _modeControl.selectedSegmentIndex = 1;
    } else if ([mode isEqualToString:@"standard"]) {
        _modeControl.selectedSegmentIndex = 2;
    } else {
        _modeControl.selectedSegmentIndex = 0;
    }
    double offset = kUltraDefaultTopOffset;
    double scale = kUltraDefaultCompactScale;
    BOOL hideActive = NO;
    get_double(plist, @"topOffsetPt", &offset);
    get_double(plist, @"compactScale", &scale);
    BOOL expand;
    if (!get_bool(plist, @"hideActive", &hideActive) && get_bool(plist, @"expandOnLiveActivity", &expand))
        hideActive = !expand;

    // Preserve out-of-range offsets in old plists until the user moves this slider.
    _topOffset = offset;
    _offsetCell.slider.value = (float)offset;
    _compactScale = scale;
    _scaleCell.slider.value = (float)scale;
    _expandSwitch.on = !hideActive;
    [self syncPreviewAndLabels];

    _statusText = plist
        ? @"Loaded your saved Island settings."
        : @"Using Galaxy S24 Ultra defaults (plist created on first change).";
}

- (void)onPreviewToggleChanged {
    [self syncPreviewAndLabels];
}

- (void)onModeChanged {
    // An expanded example looks identical for all three modes. Show the idle result.
    _previewActiveSwitch.on = NO;
    [self onPrefsChangedImmediate];
}

- (void)onScaleChanged:(UISlider *)slider {
    _compactScale = round((double)slider.value * 100.0) / 100.0;
    [self onSliderValueChanged];
}

- (void)onOffsetChanged:(UISlider *)slider {
    _topOffset = round((double)slider.value * 10.0) / 10.0;
    [self onSliderValueChanged];
}

- (void)onSliderValueChanged {
    _previewActiveSwitch.on = NO;
    [self syncPreviewAndLabels];
    if (_previewSaveTimer)
        return;
    __weak OneiOSIslandViewController *weakSelf = self;
    _previewSaveTimer = [NSTimer timerWithTimeInterval:0.125
                                              repeats:NO
                                                block:^(NSTimer *timer) {
        OneiOSIslandViewController *controller = weakSelf;
        if (!controller || controller->_previewSaveTimer != timer)
            return;
        controller->_previewSaveTimer = nil;
        [controller savePreferencesForPreview:YES];
    }];
    [[NSRunLoop mainRunLoop] addTimer:_previewSaveTimer forMode:NSRunLoopCommonModes];
}

- (void)onSliderTouchEnded {
    [self onPrefsChangedImmediate];
}

- (void)onPrefsChangedImmediate {
    [_previewSaveTimer invalidate];
    _previewSaveTimer = nil;
    [self syncPreviewAndLabels];
    [self savePreferencesForPreview:NO];
}

- (void)resetS24UltraPreset {
    _modeControl.selectedSegmentIndex = 0;
    _topOffset = kUltraDefaultTopOffset;
    _offsetCell.slider.value = (float)kUltraDefaultTopOffset;
    _compactScale = kUltraDefaultCompactScale;
    _scaleCell.slider.value = (float)kUltraDefaultCompactScale;
    _expandSwitch.on = YES;
    _previewActiveSwitch.on = NO;
    [self onPrefsChangedImmediate];
}

- (void)applyStockPreset {
    _modeControl.selectedSegmentIndex = 2;
    [self onModeChanged];
}

- (void)savePreferencesForPreview:(BOOL)preview {
    double offset = _topOffset;
    double scale = _compactScale;
    BOOL expand = _expandSwitch.on;
    NSString *mode = [self selectedModeString];
    uint64_t nowMs = (uint64_t)llround([[NSDate date] timeIntervalSince1970] * 1000.0);
    _lastSaveStamp = MAX(nowMs, _lastSaveStamp + 1);

    NSMutableDictionary *dict = [_loadedPreferences mutableCopy];
    [dict addEntriesFromDictionary:@{
        @"schemaVersion" : @1,
        @"mode" : mode,
        @"topOffsetPt" : @(offset),
        @"compactScale" : @(scale),
        @"hideActive" : @(!expand),
        @"expandOnLiveActivity" : @(expand),
        @"deviceProfile" : [mode isEqualToString:@"standard"] ? @"iphone18_2" : @"samsung_ultra",
        @"updatedAtMs" : @(_lastSaveStamp),
    }];

    NSError *err = nil;
    NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:dict
                                                                 format:NSPropertyListXMLFormat_v1_0
                                                                options:0
                                                                  error:&err];
    if (!xmlData) {
        _statusText = [NSString stringWithFormat:@"Plist serialize error: %@", err.localizedDescription];
        [self refreshStatusFooter];
        return;
    }

    NSString *writeErr = nil;
    BOOL wrote;
    if (preview) {
        // Keep the atomic rename, without forcing a synchronous disk flush during a drag.
        wrote = [xmlData writeToFile:kOneiOSIslandPlistPath options:NSDataWritingAtomic error:&err];
        if (!wrote) writeErr = err.localizedDescription;
    } else {
        NSString *parent = [kOneiOSIslandPlistPath stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:parent
                                  withIntermediateDirectories:YES
                                                   attributes:@{ NSFilePosixPermissions : @(0755) }
                                                        error:nil];
        wrote = oneios_atomic_write_data(kOneiOSIslandPlistPath, xmlData, &writeErr);
    }
    if (wrote) {
        int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        BOOL sent = NO;
        if (fd >= 0) {
            sent = sendto(fd, "1", 1, MSG_DONTWAIT, (const struct sockaddr *)&kIslandWake, sizeof(kIslandWake)) == 1;
            close(fd);
        }
        uint32_t notifyStatus = notify_post(kOneiOSIslandNotifyName);
        _statusText = sent || notifyStatus == NOTIFY_STATUS_OK
            ? @"Saved. Sent the layout to SpringBoard."
            : @"Saved. SpringBoard could not be reached.";
    } else {
        _statusText = [NSString stringWithFormat:@"Save failed: %@.", writeErr ?: @"unknown error"];
    }
    [self refreshStatusFooter];
}

- (void)refreshStatusFooter {
    UITableViewHeaderFooterView *footer = [self.tableView footerViewForSection:2];
    if (footer) {
        footer.textLabel.text = _statusText;
        [footer setNeedsLayout];
    }
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return 3; /* Mode segmented control, Show Active switch, Preview Active switch */
        case 1: return 2; /* Top Offset slider, Compact Scale slider */
        case 2: return 2; /* Reset S24 Ultra, Stock iPhone */
        default: return 0;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    switch (section) {
        case 0: return @"Mode & Behavior";
        case 1: return @"Compact Geometry";
        case 2: return @"Presets";
        default: return nil;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section == 1) {
        return @"Vertical offset stays bounded so the compact pill always covers the S24 Ultra front camera lens.";
    }
    if (section == 2) {
        return _statusText;
    }
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == 0) {
        if (indexPath.row == 0) {
            static NSString *const kModeId = @"ModeSegCell";
            UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kModeId];
            if (!cell) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kModeId];
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
            }
            if (_modeControl.superview != cell.contentView) {
                [_modeControl removeFromSuperview];
                [cell.contentView addSubview:_modeControl];
                [NSLayoutConstraint activateConstraints:@[
                    [_modeControl.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:10.0],
                    [_modeControl.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-10.0],
                    [_modeControl.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16.0],
                    [_modeControl.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16.0],
                    [_modeControl.heightAnchor constraintGreaterThanOrEqualToConstant:32.0],
                ]];
            }
            return cell;
        }
        static NSString *const kSwId = @"SwitchCell";
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kSwId];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kSwId];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.textLabel.font = oneios_font(UIFontTextStyleBody);
            cell.textLabel.adjustsFontForContentSizeCategory = YES;
        }
        if (indexPath.row == 1) {
            cell.textLabel.text = @"Expand for Live Activities";
            cell.accessoryView = _expandSwitch;
        } else {
            cell.textLabel.text = @"Preview Active Activity";
            cell.accessoryView = _previewActiveSwitch;
        }
        return cell;
    }

    if (indexPath.section == 1) {
        return indexPath.row == 0 ? _offsetCell : _scaleCell;
    }

    static NSString *const kPresetId = @"PresetCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kPresetId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kPresetId];
        cell.textLabel.font = oneios_font(UIFontTextStyleBody);
        cell.textLabel.adjustsFontForContentSizeCategory = YES;
    }
    if (indexPath.row == 0) {
        cell.textLabel.text = @"Reset to S24 Ultra Default";
        cell.textLabel.textColor = UIColor.systemBlueColor;
        cell.imageView.image = oneios_symbol(@"arrow.counterclockwise", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.systemBlueColor;
    } else {
        cell.textLabel.text = @"Stock iPhone Layout";
        cell.textLabel.textColor = UIColor.labelColor;
        cell.imageView.image = oneios_symbol(@"iphone.gen3", UIImageSymbolScaleMedium);
        cell.imageView.tintColor = UIColor.secondaryLabelColor;
    }
    return cell;
}

#pragma mark - UITableViewDelegate

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section != 2) return;
    if (indexPath.row == 0) {
        [self resetS24UltraPreset];
    } else if (indexPath.row == 1) {
        [self applyStockPreset];
    }
}

@end

/* -------------------------------------------------------------------------- */
/* Tab 4: Logs (iOS 27 HIG Navigation Bar + Segmented Filter + Live Tail)     */
/* -------------------------------------------------------------------------- */

@interface OneiOSLogsViewController : UIViewController
@end

@implementation OneiOSLogsViewController {
    UISegmentedControl *_filterControl;
    UILabel *_metaLabel;
    UITextView *_textView;
    NSString *_rawLogText;
    NSString *_filteredLogText;
    NSString *_resolvedLogPath;
    BOOL _visible;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        self.title = @"Logs";
        _rawLogText = @"";
        _filteredLogText = @"";
        _resolvedLogPath = [kOneiOSPrimaryRunDir stringByAppendingPathComponent:kOneiOSRecentLogFile];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;

    UIBarButtonItem *refreshItem = [[UIBarButtonItem alloc]
        initWithImage:oneios_symbol(@"arrow.clockwise", UIImageSymbolScaleMedium)
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(reloadLogs)];
    UIBarButtonItem *shareItem = [[UIBarButtonItem alloc]
        initWithImage:oneios_symbol(@"square.and.arrow.up", UIImageSymbolScaleMedium)
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(shareLogs:)];
    UIBarButtonItem *copyItem = [[UIBarButtonItem alloc]
        initWithImage:oneios_symbol(@"doc.on.doc", UIImageSymbolScaleMedium)
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(copyLogs)];
    self.navigationItem.rightBarButtonItems = @[ shareItem, copyItem, refreshItem ];

    _filterControl = [[UISegmentedControl alloc] initWithItems:@[ @"All", @"GPU", @"Wi-Fi", @"Camera", @"Thermal" ]];
    _filterControl.translatesAutoresizingMaskIntoConstraints = NO;
    _filterControl.selectedSegmentIndex = 0;
    [_filterControl addTarget:self action:@selector(applyFilter) forControlEvents:UIControlEventValueChanged];

    _metaLabel = [[UILabel alloc] init];
    _metaLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _metaLabel.font = oneios_font(UIFontTextStyleFootnote);
    _metaLabel.textColor = UIColor.secondaryLabelColor;
    _metaLabel.adjustsFontForContentSizeCategory = YES;
    _metaLabel.text = _resolvedLogPath;

    UIView *logCard = [[UIView alloc] init];
    logCard.translatesAutoresizingMaskIntoConstraints = NO;
    logCard.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    logCard.layer.cornerRadius = 16.0;
    logCard.layer.cornerCurve = kCACornerCurveContinuous;
    logCard.layer.masksToBounds = YES;

    _textView = [[UITextView alloc] init];
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    _textView.editable = NO;
    _textView.selectable = YES;
    _textView.alwaysBounceVertical = YES;
    _textView.backgroundColor = UIColor.clearColor;
    _textView.textColor = UIColor.labelColor;
    _textView.font = oneios_mono_code_font(12.0);
    _textView.adjustsFontForContentSizeCategory = YES;
    _textView.textContainerInset = UIEdgeInsetsMake(12.0, 12.0, 12.0, 12.0);
    [logCard addSubview:_textView];

    [self.view addSubview:_filterControl];
    [self.view addSubview:_metaLabel];
    [self.view addSubview:logCard];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_filterControl.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8.0],
        [_filterControl.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16.0],
        [_filterControl.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16.0],

        [_metaLabel.topAnchor constraintEqualToAnchor:_filterControl.bottomAnchor constant:8.0],
        [_metaLabel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20.0],
        [_metaLabel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20.0],

        [logCard.topAnchor constraintEqualToAnchor:_metaLabel.bottomAnchor constant:8.0],
        [logCard.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16.0],
        [logCard.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16.0],
        [logCard.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-12.0],

        [_textView.topAnchor constraintEqualToAnchor:logCard.topAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:logCard.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:logCard.leadingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:logCard.trailingAnchor],
    ]];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onTelemetryTick)
                                                 name:kOneiOSTelemetryUpdatedNotification
                                               object:nil];
    [self reloadLogs];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    _visible = YES;
    [self reloadLogs];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    _visible = NO;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onTelemetryTick {
    if (_visible) {
        [self reloadLogs];
    }
}

- (BOOL)lineMatchesCurrentFilter:(NSString *)line {
    NSInteger idx = _filterControl.selectedSegmentIndex;
    if (idx <= 0) return YES;
    NSString *low = line.lowercaseString;
    switch (idx) {
        case 1: /* GPU */
            return [low containsString:@"gpu"] || [low containsString:@"kgsl"] ||
                   [low containsString:@"scanout"] || [low containsString:@"vulkan"] ||
                   [low containsString:@"turnip"] || [low containsString:@"reims"] ||
                   [low containsString:@"frame"] || [low containsString:@"drm"] ||
                   [low containsString:@"metal"] || [low containsString:@"fps"];
        case 2: /* Wi-Fi */
            return [low containsString:@"wifi"] || [low containsString:@"wi-fi"] ||
                   [low containsString:@"wlan"] || [low containsString:@"uplink"] ||
                   [low containsString:@"dns"] || [low containsString:@"en0"] ||
                   [low containsString:@"net"];
        case 3: /* Camera */
            return [low containsString:@"camera"] || [low containsString:@"cam"] ||
                   [low containsString:@"isp"] || [low containsString:@"avcapture"];
        case 4: /* Thermal */
            return [low containsString:@"thermal"] || [low containsString:@"temp"] ||
                   [low containsString:@"soc"] || [low containsString:@"lrp"] ||
                   [low containsString:@"skin"] || [low containsString:@"battery"];
        default:
            return YES;
    }
}

- (void)applyFilter {
    BOOL atBottom = (_textView.contentOffset.y + _textView.bounds.size.height + 36.0 >= _textView.contentSize.height);
    if (_rawLogText.length == 0) {
        _filteredLogText = @"";
        _textView.text = [NSString stringWithFormat:@"No log entries yet.\n\nWaiting for %@ from the OneiOS host bridge.",
                                                    _resolvedLogPath];
        _metaLabel.text = [NSString stringWithFormat:@"%@ · empty", _resolvedLogPath];
        return;
    }

    NSArray<NSString *> *allLines = [_rawLogText componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSMutableArray<NSString *> *matched = [NSMutableArray arrayWithCapacity:allLines.count];
    for (NSString *line in allLines) {
        if (line.length == 0) continue;
        if ([self lineMatchesCurrentFilter:line]) {
            [matched addObject:line];
        }
    }

    NSString *filterName = [_filterControl titleForSegmentAtIndex:_filterControl.selectedSegmentIndex] ?: @"All";
    if (matched.count == 0) {
        _filteredLogText = @"";
        _textView.text = [NSString stringWithFormat:@"No %@ log entries in the recent buffer.", filterName];
        _metaLabel.text = [NSString stringWithFormat:@"%@ · 0 matching (%@)", _resolvedLogPath, filterName];
        return;
    }

    NSString *joined = [matched componentsJoinedByString:@"\n"];
    if (![joined isEqualToString:_filteredLogText]) {
        _filteredLogText = joined;
        _textView.text = joined;
        if (atBottom && _textView.text.length > 0) {
            [_textView scrollRangeToVisible:NSMakeRange(_textView.text.length - 1, 1)];
        }
    }
    _metaLabel.text = [NSString stringWithFormat:@"%@ · %lu lines (%@)",
                                                 _resolvedLogPath, (unsigned long)matched.count, filterName];
}

- (void)reloadLogs {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *resolved = oneios_resolve_read_path(kOneiOSRecentLogFile);
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:resolved];
        NSString *text = nil;
        if (fh) {
            unsigned long long size = [fh seekToEndOfFile];
            const unsigned long long maxBytes = 65536ULL;
            [fh seekToFileOffset:(size > maxBytes) ? (size - maxBytes) : 0ULL];
            NSData *data = [fh readDataToEndOfFile];
            [fh closeFile];
            if (data.length > 0) {
                text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                if (!text) {
                    text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_resolvedLogPath = resolved;
            self->_rawLogText = text ?: @"";
            [self applyFilter];
        });
    });
}

- (void)copyLogs {
    NSString *payload = _filteredLogText.length > 0 ? _filteredLogText : _rawLogText;
    if (payload.length > 0) {
        UIPasteboard.generalPasteboard.string = payload;
        _metaLabel.text = @"Copied visible logs to clipboard.";
    } else {
        _metaLabel.text = @"Nothing to copy.";
    }
}

- (void)shareLogs:(UIBarButtonItem *)sender {
    NSString *payload = _filteredLogText.length > 0 ? _filteredLogText : _rawLogText;
    if (payload.length == 0) {
        _metaLabel.text = @"No log entries available to share.";
        return;
    }
    UIActivityViewController *sheet = [[UIActivityViewController alloc] initWithActivityItems:@[ payload ]
                                                                        applicationActivities:nil];
    if (sheet.popoverPresentationController) {
        sheet.popoverPresentationController.barButtonItem = sender;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

@end

/* -------------------------------------------------------------------------- */
/* AppDelegate & Scene Delegate Entry Points                                  */
/* -------------------------------------------------------------------------- */
/* iOS 27 requires SDK 27 apps to adopt the UIScene lifecycle: without a      */
/* UIApplicationSceneManifest, UIKit deliberately traps at launch in          */
/* ____UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption. The      */
/* window therefore belongs to OneiOSSceneDelegate, not the app delegate.     */

@interface OneiOSAppDelegate : UIResponder <UIApplicationDelegate>
@end

@interface OneiOSSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation OneiOSSceneDelegate

- (UINavigationController *)wrapTab:(UIViewController *)vc
                              title:(NSString *)tabTitle
                             symbol:(NSString *)symbol
                                tag:(NSInteger)tag {
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.navigationBar.prefersLargeTitles = YES;
    UIImage *img = [UIImage systemImageNamed:symbol];
    nav.tabBarItem = [[UITabBarItem alloc] initWithTitle:tabTitle image:img tag:tag];
    return nav;
}

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    (void)connectionOptions;

    UIWindowScene *windowScene = (UIWindowScene *)scene;

    UINavigationController *overviewNav = [self wrapTab:[[OneiOSOverviewViewController alloc] init]
                                                  title:@"Overview"
                                                 symbol:@"gauge.with.dots.needle.67percent"
                                                    tag:0];
    UINavigationController *thermalsNav = [self wrapTab:[[OneiOSThermalsViewController alloc] init]
                                                  title:@"Thermals"
                                                 symbol:@"thermometer.medium"
                                                    tag:1];
    UINavigationController *islandNav = [self wrapTab:[[OneiOSIslandViewController alloc] init]
                                                title:@"Island"
                                               symbol:@"iphone.gen3"
                                                  tag:2];
    UINavigationController *logsNav = [self wrapTab:[[OneiOSLogsViewController alloc] init]
                                              title:@"Logs"
                                             symbol:@"doc.text.magnifyingglass"
                                                tag:3];

    UITabBarController *tabs = [[UITabBarController alloc] init];
    tabs.viewControllers = @[ overviewNav, thermalsNav, islandNav, logsNav ];

    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];
    self.window.tintColor = UIColor.systemBlueColor;
    self.window.rootViewController = tabs;
    [self.window makeKeyAndVisible];
}

@end

@implementation OneiOSAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;
    signal(SIGPIPE, SIG_IGN);

    [[OneiOSTelemetryStore sharedStore] start];

    return YES;
}

- (UISceneConfiguration *)application:(UIApplication *)application
    configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                                   options:(UISceneConnectionOptions *)options {
    (void)application;
    (void)options;
    UISceneConfiguration *config = [[UISceneConfiguration alloc]
        initWithName:@"Default Configuration"
         sessionRole:connectingSceneSession.role];
    config.delegateClass = [OneiOSSceneDelegate class];
    return config;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([OneiOSAppDelegate class]));
    }
}
