// SPDX-License-Identifier: BSD-2-Clause-Patent
// Standalone App Store MZAuth client via loopback sapd (independent of akd / Anisette / iCloud).
// Security invariants:
//   - Never logs or persists passwords, 2FA codes, X-Token, or cookies.
//   - Never bypasses 2FA: when Apple issues a 2FA challenge, exits cleanly (code 3) so the user
//     submits the real 6-digit verification code from their trusted device.
//   - Session plist is stored with mode 0600 and contains only dsPersonId, passwordToken,
//     normalized storefront, pod host, and GUID (no password, no 2FA code).
#import "oneios_mzauth.h"
#import "oneios_mzauth_core.h"

#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

static NSString *const kOneiOSMZAuthUserAgent =
    @"iTunes/12.6.5 (Macintosh; OS X 10.13.6) AppleWebKit/605.1.15";
static NSString *const kOneiOSMZAuthInitURL =
    @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate";

/* Delegate that preserves POST method, body, and X-Apple-ActionSignature across Apple's
 * 302 redirect from auth.itunes.apple.com to pXX-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate. */
@interface OneiOSMZAuthRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@property (nonatomic, copy) NSData *postBody;
@property (nonatomic, copy) NSString *actionSignature;
@property (nonatomic, copy) NSString *userAgent;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *anisetteHeaders;
@property (nonatomic, copy) NSString *finalHost;
@end

@implementation OneiOSMZAuthRedirectDelegate
- (void)URLSession:(NSURLSession *)session
                          task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response
                    newRequest:(NSURLRequest *)request
             completionHandler:(void (^)(NSURLRequest *_Nullable))completionHandler
{
    (void)session;
    (void)task;
    if (!request.URL) {
        completionHandler(nil);
        return;
    }
    fprintf(stderr, "oneios-ipa auth-login: redirect HTTP %ld -> %s%s\n",
            (long)response.statusCode, request.URL.host.UTF8String ?: "?", request.URL.path.UTF8String ?: "/");
    self.finalHost = request.URL.host;
    NSMutableURLRequest *mut = [request mutableCopy];
    if (self.postBody.length > 0) {
        mut.HTTPMethod = @"POST";
        mut.HTTPBody = self.postBody;
        [mut setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
        [mut setValue:[NSString stringWithFormat:@"%lu", (unsigned long)self.postBody.length]
            forHTTPHeaderField:@"Content-Length"];
    }
    [mut setValue:(self.userAgent.length > 0 ? self.userAgent : kOneiOSMZAuthUserAgent)
        forHTTPHeaderField:@"User-Agent"];
    if (self.actionSignature.length > 0) {
        [mut setValue:self.actionSignature forHTTPHeaderField:@"X-Apple-ActionSignature"];
    }
    for (NSString *k in self.anisetteHeaders) {
        [mut setValue:self.anisetteHeaders[k] forHTTPHeaderField:k];
    }
    completionHandler(mut);
}
@end

static NSData *mzauth_http_sync(NSURLSession *session, NSURLRequest *request, NSHTTPURLResponse **respOut,
                                NSError **errOut)
{
    __block NSData *outData = nil;
    __block NSHTTPURLResponse *outResp = nil;
    __block NSError *outErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [session
        dataTaskWithRequest:request
          completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
              outData = [data copy];
              if ([response isKindOfClass:[NSHTTPURLResponse class]])
                  outResp = (NSHTTPURLResponse *)response;
              outErr = error;
              dispatch_semaphore_signal(sem);
          }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC))) != 0) {
        [task cancel];
        if (errOut) {
            *errOut = [NSError errorWithDomain:@"org.oneios.mzauth"
                                          code:-10
                                      userInfo:@{NSLocalizedDescriptionKey : @"HTTP request timed out"}];
        }
        return nil;
    }
    if (respOut)
        *respOut = outResp;
    if (errOut)
        *errOut = outErr;
    return outData;
}

static NSDictionary<NSString *, NSString *> *mzauth_fetch_amd_headers(void)
{
    const char *envUrl = getenv("ONEIOS_AMD_URL");
    if (!envUrl || envUrl[0] == '\0')
        envUrl = getenv("ONEIOS_ANISETTE_URL");
    if (!envUrl || envUrl[0] == '\0')
        return nil;
    NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:envUrl]];
    if (!url)
        return nil;
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.connectionProxyDictionary = @{};
    cfg.timeoutIntervalForRequest = 10.0;
    NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    NSHTTPURLResponse *resp = nil;
    NSData *data = mzauth_http_sync(sess, req, &resp, NULL);
    [sess finishTasksAndInvalidate];
    if (!resp || resp.statusCode != 200 || data.length == 0)
        return nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]])
        return nil;
    NSDictionary *d = (NSDictionary *)parsed;
    /* MZFinance Type 2 AMD strictly expects ONLY X-Apple-AMD (OTP) and X-Apple-AMD-M (MID)
     * provisioned under dsid=-1. Extra headers (e.g. X-Apple-AMD-RINFO) trigger HTTP 204. */
    id amdOtp = d[@"X-Apple-AMD"];
    id amdMid = d[@"X-Apple-AMD-M"];
    if (![amdOtp isKindOfClass:[NSString class]] || ((NSString *)amdOtp).length == 0 ||
        ![amdMid isKindOfClass:[NSString class]] || ((NSString *)amdMid).length == 0) {
        return nil;
    }
    return @{
        @"X-Apple-AMD" : (NSString *)amdOtp,
        @"X-Apple-AMD-M" : (NSString *)amdMid,
    };
}

static NSString *mzauth_sapd_sign(NSData *payload, const char *sapd_url_c, NSError **errOut)
{
    NSString *urlStr = (sapd_url_c && sapd_url_c[0] != '\0') ? [NSString stringWithUTF8String:sapd_url_c]
                                                             : @ONEIOS_MZAUTH_DEFAULT_SAPD_URL;
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) {
        if (errOut) {
            *errOut = [NSError errorWithDomain:@"org.oneios.mzauth"
                                          code:-1
                                      userInfo:@{NSLocalizedDescriptionKey : @"Invalid sapd URL"}];
        }
        return nil;
    }
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.connectionProxyDictionary = @{};
    cfg.URLCache = nil;
    cfg.HTTPCookieStorage = nil;
    cfg.timeoutIntervalForRequest = 20.0;
    NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.HTTPBody = payload;
    [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];

    NSHTTPURLResponse *resp = nil;
    NSError *err = nil;
    NSData *sig = mzauth_http_sync(sess, req, &resp, &err);
    [sess finishTasksAndInvalidate];
    if (!resp || resp.statusCode != 200 || sig.length == 0) {
        if (errOut) {
            *errOut = err ?: [NSError errorWithDomain:@"org.oneios.mzauth"
                                                 code:(resp ? resp.statusCode : -2)
                                             userInfo:@{NSLocalizedDescriptionKey : @"sapd /sign unavailable"}];
        }
        return nil;
    }
    return [sig base64EncodedStringWithOptions:0];
}

static BOOL mzauth_sapd_healthy(const char *sapd_url_c)
{
    NSString *urlStr = (sapd_url_c && sapd_url_c[0] != '\0') ? [NSString stringWithUTF8String:sapd_url_c]
                                                             : @ONEIOS_MZAUTH_DEFAULT_SAPD_URL;
    NSURL *signUrl = [NSURL URLWithString:urlStr];
    NSURL *healthUrl = [NSURL URLWithString:@"/healthz" relativeToURL:signUrl];
    if (!healthUrl)
        return NO;
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.connectionProxyDictionary = @{};
    cfg.timeoutIntervalForRequest = 5.0;
    NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:healthUrl];
    NSHTTPURLResponse *resp = nil;
    (void)mzauth_http_sync(sess, req, &resp, NULL);
    [sess finishTasksAndInvalidate];
    return resp && resp.statusCode == 200;
}

static NSString *mzauth_default_guid(void)
{
    /* Deterministic 12-hex device GUID derived from host UUID or random fallback. */
    NSString *uuid = [[NSUUID UUID] UUIDString];
    NSString *clean = [uuid stringByReplacingOccurrencesOfString:@"-" withString:@""];
    if (clean.length >= 12)
        return [[clean substringToIndex:12] uppercaseString];
    return @"AABBCCDDEEFF";
}

static int mzauth_read_password(char *buf, size_t cap)
{
    if (!buf || cap < 2)
        return -1;
    int is_tty = isatty(STDIN_FILENO);
    struct termios oldt, newt;
    if (is_tty) {
        fprintf(stderr, "Apple Account password: ");
        fflush(stderr);
        if (tcgetattr(STDIN_FILENO, &oldt) == 0) {
            newt = oldt;
            newt.c_lflag &= ~(tcflag_t)ECHO;
            (void)tcsetattr(STDIN_FILENO, TCSANOW, &newt);
        }
    }
    char *line = fgets(buf, (int)cap, stdin);
    if (is_tty) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        fprintf(stderr, "\n");
    }
    if (!line)
        return -1;
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';
    return len > 0 ? 0 : -1;
}

static int mzauth_write_session_file(NSDictionary *sessionDict)
{
    NSString *path = @ONEIOS_MZAUTH_SESSION_PATH;
    NSString *dir = [path stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:sessionDict
                                                              format:NSPropertyListBinaryFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (data.length == 0)
        return -1;

    int fd = open(ONEIOS_MZAUTH_SESSION_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    ssize_t written = write(fd, data.bytes, data.length);
    (void)fchmod(fd, 0600);
    close(fd);
    return (written == (ssize_t)data.length) ? 0 : -1;
}

static NSDictionary *mzauth_read_session_file(void)
{
    NSData *data = [NSData dataWithContentsOfFile:@ONEIOS_MZAUTH_SESSION_PATH];
    if (data.length == 0)
        return nil;
    id parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

int oneios_mzauth_login(const char *email, const char *twofa_code, const char *sapd_url, const char *guid_opt)
{
    @autoreleasepool {
        if (!email || email[0] == '\0') {
            fprintf(stderr, "oneios-ipa auth-login: --email is required\n");
            return 2;
        }
        if (twofa_code && twofa_code[0] != '\0' && !oneios_mzauth_validate_2fa_code_c(twofa_code)) {
            fprintf(stderr, "oneios-ipa auth-login: --code must be exactly 6 digits\n");
            return 2;
        }

        NSString *guid = nil;
        if (guid_opt && guid_opt[0] != '\0') {
            if (!oneios_mzauth_validate_guid_c(guid_opt)) {
                fprintf(stderr, "oneios-ipa auth-login: --guid must be 12 hex characters\n");
                return 2;
            }
            guid = [[NSString stringWithUTF8String:guid_opt] uppercaseString];
        } else {
            NSDictionary *existing = mzauth_read_session_file();
            NSString *savedGuid = [existing[@"guid"] isKindOfClass:[NSString class]] ? existing[@"guid"] : nil;
            guid = (savedGuid.length == 12) ? savedGuid : mzauth_default_guid();
        }

        char passwordBuf[256];
        char combinedBuf[272];
        memset(passwordBuf, 0, sizeof(passwordBuf));
        memset(combinedBuf, 0, sizeof(combinedBuf));

        if (mzauth_read_password(passwordBuf, sizeof(passwordBuf)) != 0) {
            oneios_mzauth_secure_zero_c(passwordBuf, sizeof(passwordBuf));
            fprintf(stderr, "oneios-ipa auth-login: failed to read password from stdin\n");
            return 1;
        }
        if (!oneios_mzauth_format_password_c(passwordBuf, twofa_code, combinedBuf, sizeof(combinedBuf))) {
            oneios_mzauth_secure_zero_c(passwordBuf, sizeof(passwordBuf));
            oneios_mzauth_secure_zero_c(combinedBuf, sizeof(combinedBuf));
            fprintf(stderr, "oneios-ipa auth-login: invalid password or 2FA code\n");
            return 2;
        }
        oneios_mzauth_secure_zero_c(passwordBuf, sizeof(passwordBuf));

        BOOL hasCode = (twofa_code && twofa_code[0] != '\0');
        NSDictionary *payloadDict = @{
            @"appleId" : [NSString stringWithUTF8String:email],
            @"attempt" : hasCode ? @"2" : @"1",
            @"createSession" : @"true",
            @"guid" : guid,
            @"password" : [NSString stringWithUTF8String:combinedBuf],
            @"rmp" : @"0",
            @"why" : @"signIn",
        };
        oneios_mzauth_secure_zero_c(combinedBuf, sizeof(combinedBuf));

        NSData *body = [NSPropertyListSerialization dataWithPropertyList:payloadDict
                                                                  format:NSPropertyListXMLFormat_v1_0
                                                                 options:0
                                                                   error:nil];
        if (body.length == 0) {
            fprintf(stderr, "oneios-ipa auth-login: failed to serialize MZAuth plist\n");
            return 1;
        }

        NSError *sapdErr = nil;
        NSString *sig = mzauth_sapd_sign(body, sapd_url, &sapdErr);
        if (sig.length == 0) {
            fprintf(stderr, "oneios-ipa auth-login: sapd signing failed: %s\n",
                    sapdErr.localizedDescription.UTF8String ?: "unavailable");
            return 1;
        }

        const char *envPod = getenv("ONEIOS_MZAUTH_POD");
        NSString *initPod = (envPod && envPod[0] == 'p' && strlen(envPod) <= 5)
                                ? [NSString stringWithUTF8String:envPod]
                                : @"p25";
        NSString *initHost = [NSString stringWithFormat:@"%@-buy.itunes.apple.com", initPod];
        NSString *urlStr = [NSString
            stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/authenticate?guid=%@", initHost, guid];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
        req.HTTPMethod = @"POST";
        req.HTTPBody = body;
        [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
        [req setValue:[NSString stringWithFormat:@"%lu", (unsigned long)body.length]
            forHTTPHeaderField:@"Content-Length"];
        const char *envUa = getenv("ONEIOS_MZAUTH_UA");
        NSString *ua = (envUa && envUa[0] != '\0') ? [NSString stringWithUTF8String:envUa] : kOneiOSMZAuthUserAgent;
        [req setValue:ua forHTTPHeaderField:@"User-Agent"];
        [req setValue:sig forHTTPHeaderField:@"X-Apple-ActionSignature"];

        NSDictionary<NSString *, NSString *> *aniHeaders = mzauth_fetch_amd_headers();
        for (NSString *k in aniHeaders) {
            [req setValue:aniHeaders[k] forHTTPHeaderField:k];
        }

        OneiOSMZAuthRedirectDelegate *delegate = [[OneiOSMZAuthRedirectDelegate alloc] init];
        delegate.postBody = body;
        delegate.actionSignature = sig;
        delegate.userAgent = ua;
        delegate.anisetteHeaders = aniHeaders;
        delegate.finalHost = initHost;

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.URLCache = nil;
        cfg.HTTPCookieStorage = nil;
        NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];

        NSHTTPURLResponse *resp = nil;
        NSError *netErr = nil;
        NSData *respData = mzauth_http_sync(sess, req, &resp, &netErr);
        [sess finishTasksAndInvalidate];

        if (!resp || respData.length == 0) {
            fprintf(stderr, "oneios-ipa auth-login: %s (HTTP %ld host=%s path=%s len=%lu)\n",
                    netErr ? netErr.localizedDescription.UTF8String : "empty response body",
                    resp ? (long)resp.statusCode : 0L,
                    resp.URL.host.UTF8String ?: "?",
                    resp.URL.path.UTF8String ?: "?",
                    (unsigned long)respData.length);
            return 1;
        }

        id parsed = [NSPropertyListSerialization propertyListWithData:respData options:0 format:NULL error:nil];
        if (![parsed isKindOfClass:[NSDictionary class]]) {
            fprintf(stderr, "oneios-ipa auth-login: unexpected non-plist response (HTTP %ld host=%s path=%s)\n",
                    (long)resp.statusCode, resp.URL.host.UTF8String ?: "?", resp.URL.path.UTF8String ?: "?");
            return 1;
        }
        NSDictionary *dict = (NSDictionary *)parsed;
        NSString *customerMsg = [dict[@"customerMessage"] isKindOfClass:[NSString class]] ? dict[@"customerMessage"] : nil;
        NSString *failureType = dict[@"failureType"] ? [dict[@"failureType"] description] : nil;

        if (oneios_mzauth_is_amd_provisioning_action_c(customerMsg.UTF8String)) {
            fprintf(stderr, "oneios-ipa auth-login: Type 2 AMD provisioning required (%s); set ONEIOS_AMD_URL\n",
                    customerMsg.UTF8String);
            return 4;
        }
        if (oneios_mzauth_is_2fa_challenge_c(customerMsg.UTF8String, failureType.UTF8String)) {
            printf("2FA required: Apple sent a 6-digit verification code to your trusted device.\n"
                   "Re-run with: oneios-ipa auth-login --email %s --code <6digits>\n",
                   email);
            return 3;
        }

        NSString *dsid = dict[@"dsPersonId"] ? [dict[@"dsPersonId"] description] : nil;
        NSString *token = [dict[@"passwordToken"] isKindOfClass:[NSString class]] ? dict[@"passwordToken"] : nil;
        if (dsid.length == 0 || token.length == 0) {
            fprintf(stderr, "oneios-ipa auth-login: authentication failed (HTTP %ld failureType=%s message=%s)\n",
                    (long)resp.statusCode, failureType ? failureType.UTF8String : "none",
                    customerMsg ? customerMsg.UTF8String : "none");
            return 1;
        }

        NSString *rawStorefront = [resp valueForHTTPHeaderField:@"X-Set-Apple-Store-Front"];
        if (rawStorefront.length == 0)
            rawStorefront = @"143441-1,29";
        char normSf[128];
        if (!oneios_mzauth_normalize_storefront_c(rawStorefront.UTF8String, normSf, sizeof(normSf)))
            snprintf(normSf, sizeof(normSf), "143441-1,29");

        char pod[16];
        NSString *hdrPod = [resp valueForHTTPHeaderField:@"pod"] ?: [resp valueForHTTPHeaderField:@"itspod"];
        if (hdrPod.length > 0 && hdrPod.length <= 4 &&
            [hdrPod rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location ==
                NSNotFound) {
            snprintf(pod, sizeof(pod), "p%s", hdrPod.UTF8String);
        } else {
            oneios_mzauth_extract_pod_from_host_c(delegate.finalHost.UTF8String, pod, sizeof(pod));
        }

        NSDictionary *sessionDict = @{
            @"dsPersonId" : dsid,
            @"passwordToken" : token,
            @"storefront" : [NSString stringWithUTF8String:normSf],
            @"pod" : [NSString stringWithUTF8String:pod],
            @"guid" : guid,
        };
        if (mzauth_write_session_file(sessionDict) != 0) {
            fprintf(stderr, "oneios-ipa auth-login: failed to write session file %s\n", ONEIOS_MZAUTH_SESSION_PATH);
            return 1;
        }

        printf("MZAuth login succeeded (storefront=%s, pod=%s)\n", normSf, pod);
        return 0;
    }
}

int oneios_mzauth_status(const char *sapd_url)
{
    @autoreleasepool {
        BOOL sapdOk = mzauth_sapd_healthy(sapd_url);
        NSDictionary *sess = mzauth_read_session_file();
        BOOL signedIn = sess && [sess[@"dsPersonId"] isKindOfClass:[NSString class]] &&
                        [sess[@"passwordToken"] isKindOfClass:[NSString class]];
        printf("sapd_ready=%s\n", sapdOk ? "yes" : "no");
        printf("mzauth_signed_in=%s\n", signedIn ? "yes" : "no");
        if (signedIn) {
            NSString *sf = [sess[@"storefront"] isKindOfClass:[NSString class]] ? sess[@"storefront"] : @"?";
            NSString *pod = [sess[@"pod"] isKindOfClass:[NSString class]] ? sess[@"pod"] : @"p25";
            printf("storefront=%s\npod=%s\n", sf.UTF8String, pod.UTF8String);
        }
        return signedIn ? 0 : 1;
    }
}

int oneios_mzauth_logout(void)
{
    if (unlink(ONEIOS_MZAUTH_SESSION_PATH) != 0 && errno != ENOENT) {
        fprintf(stderr, "oneios-ipa auth-logout: unlink failed: %s\n", strerror(errno));
        return 1;
    }
    printf("MZAuth session cleared.\n");
    return 0;
}

int oneios_mzauth_download(const char *adam_id, const char *ext_vrs_id, const char *sapd_url, const char *out_path,
                           char *err_buf, size_t err_cap)
{
    @autoreleasepool {
        if (!adam_id || adam_id[0] == '\0' || !out_path || out_path[0] == '\0') {
            snprintf(err_buf, err_cap, "missing adam_id or out_path");
            return 2;
        }
        NSDictionary *sessDict = mzauth_read_session_file();
        NSString *dsid = [sessDict[@"dsPersonId"] isKindOfClass:[NSString class]] ? sessDict[@"dsPersonId"] : nil;
        NSString *token = [sessDict[@"passwordToken"] isKindOfClass:[NSString class]] ? sessDict[@"passwordToken"] : nil;
        NSString *storefront = [sessDict[@"storefront"] isKindOfClass:[NSString class]] ? sessDict[@"storefront"]
                                                                                        : @"143441-1,29";
        NSString *pod = [sessDict[@"pod"] isKindOfClass:[NSString class]] ? sessDict[@"pod"] : @"p25";
        NSString *guid = [sessDict[@"guid"] isKindOfClass:[NSString class]] ? sessDict[@"guid"] : mzauth_default_guid();
        if (dsid.length == 0 || token.length == 0) {
            snprintf(err_buf, err_cap, "not signed in (run: oneios-ipa auth-login --email <apple_id>)");
            return 1;
        }

        NSMutableDictionary *bodyDict = [@{
            @"creditDisplay" : @"",
            @"guid" : guid,
            @"salableAdamId" : [NSString stringWithUTF8String:adam_id],
        } mutableCopy];
        if (ext_vrs_id && ext_vrs_id[0] != '\0')
            bodyDict[@"externalVersionId"] = [NSString stringWithUTF8String:ext_vrs_id];

        NSData *body = [NSPropertyListSerialization dataWithPropertyList:bodyDict
                                                                  format:NSPropertyListXMLFormat_v1_0
                                                                 options:0
                                                                   error:nil];
        if (body.length == 0) {
            snprintf(err_buf, err_cap, "failed to serialize volumeStoreDownloadProduct plist");
            return 1;
        }

        NSError *sapdErr = nil;
        NSString *sig = mzauth_sapd_sign(body, sapd_url, &sapdErr);
        if (sig.length == 0) {
            snprintf(err_buf, err_cap, "sapd signing failed: %s",
                     sapdErr.localizedDescription.UTF8String ?: "unavailable");
            return 1;
        }

        NSString *urlStr = [NSString
            stringWithFormat:@"https://%@-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct?guid=%@",
                             pod, guid];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
        req.HTTPMethod = @"POST";
        req.HTTPBody = body;
        [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
        [req setValue:[NSString stringWithFormat:@"%lu", (unsigned long)body.length]
            forHTTPHeaderField:@"Content-Length"];
        [req setValue:kOneiOSMZAuthUserAgent forHTTPHeaderField:@"User-Agent"];
        [req setValue:dsid forHTTPHeaderField:@"X-Dsid"];
        [req setValue:dsid forHTTPHeaderField:@"iCloud-DSID"];
        [req setValue:token forHTTPHeaderField:@"X-Token"];
        [req setValue:storefront forHTTPHeaderField:@"X-Apple-Store-Front"];
        [req setValue:sig forHTTPHeaderField:@"X-Apple-ActionSignature"];

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.URLCache = nil;
        cfg.HTTPCookieStorage = nil;
        NSURLSession *urlSess = [NSURLSession sessionWithConfiguration:cfg];

        NSHTTPURLResponse *resp = nil;
        NSError *netErr = nil;
        NSData *respData = mzauth_http_sync(urlSess, req, &resp, &netErr);
        if (!resp || resp.statusCode != 200 || respData.length == 0) {
            [urlSess finishTasksAndInvalidate];
            snprintf(err_buf, err_cap, "volumeStoreDownloadProduct failed (HTTP %ld: %s)",
                     resp ? (long)resp.statusCode : 0L, netErr.localizedDescription.UTF8String ?: "no data");
            return 1;
        }

        id parsed = [NSPropertyListSerialization propertyListWithData:respData options:0 format:NULL error:nil];
        NSDictionary *dict = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
        NSArray *songList = [dict[@"songList"] isKindOfClass:[NSArray class]] ? dict[@"songList"] : nil;
        NSDictionary *song =
            (songList.count > 0 && [songList[0] isKindOfClass:[NSDictionary class]]) ? songList[0] : nil;
        NSString *downloadUrlStr = [song[@"URL"] isKindOfClass:[NSString class]] ? song[@"URL"] : nil;
        if (downloadUrlStr.length == 0) {
            [urlSess finishTasksAndInvalidate];
            NSString *ft = dict[@"failureType"] ? [dict[@"failureType"] description] : @"none";
            NSString *cm = [dict[@"customerMessage"] isKindOfClass:[NSString class]] ? dict[@"customerMessage"] : @"none";
            snprintf(err_buf, err_cap, "no download URL in songList (failureType=%s message=%s)", ft.UTF8String,
                     cm.UTF8String);
            return 1;
        }

        /* Stream IPA download directly to out_path. */
        __block NSError *dlErr = nil;
        __block NSInteger dlStatus = 0;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSURL *dlUrl = [NSURL URLWithString:downloadUrlStr];
        NSURLSessionDownloadTask *dlTask = [urlSess
            downloadTaskWithURL:dlUrl
              completionHandler:^(NSURL *location, NSURLResponse *dlResp, NSError *error) {
                  if ([dlResp isKindOfClass:[NSHTTPURLResponse class]])
                      dlStatus = ((NSHTTPURLResponse *)dlResp).statusCode;
                  if (error || !location || dlStatus != 200) {
                      dlErr = error ?: [NSError errorWithDomain:@"org.oneios.mzauth"
                                                           code:(dlStatus > 0 ? dlStatus : -3)
                                                       userInfo:@{NSLocalizedDescriptionKey : @"IPA download failed"}];
                  } else {
                      NSString *dst = [NSString stringWithUTF8String:out_path];
                      [[NSFileManager defaultManager] removeItemAtPath:dst error:nil];
                      NSError *mvErr = nil;
                      if (![[NSFileManager defaultManager] moveItemAtURL:location
                                                                   toURL:[NSURL fileURLWithPath:dst]
                                                                   error:&mvErr]) {
                          dlErr = mvErr;
                      }
                  }
                  dispatch_semaphore_signal(sem);
              }];
        [dlTask resume];
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_SEC))) != 0) {
            [dlTask cancel];
            [urlSess finishTasksAndInvalidate];
            snprintf(err_buf, err_cap, "IPA download timed out");
            return 1;
        }
        [urlSess finishTasksAndInvalidate];

        if (dlErr) {
            snprintf(err_buf, err_cap, "IPA download error: %s", dlErr.localizedDescription.UTF8String ?: "unknown");
            return 1;
        }
        printf("Downloaded IPA for adamId=%s -> %s\n", adam_id, out_path);
        return 0;
    }
}
