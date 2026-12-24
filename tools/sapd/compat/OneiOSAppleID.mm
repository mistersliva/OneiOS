// SPDX-License-Identifier: BSD-2-Clause-Patent
// Ported from brunostjohn/ios-on-switch-lmao (drivers/SwitchAppleID/SwitchAppleID.mm,
// commit 9f681c3358, merged in 90764160f4).
// Store sign-in and download hooks ported from DenialOfGravity/ios-redfin (phone/store/sapd/libmescal.m), MIT License, Copyright (c) 2026 dipa-studio. https://github.com/DenialOfGravity/ios-redfin
// Apple ID and AMS compatibility hooks for a passcode-free guest:
//   - akd/accountsd: downgrade SecAccessControl and akpu keychain writes to cku via
//     AccountsDaemon ObjC hooks and SecItem interposing (no /var/jb or inline code patching).
//   - appstored/itunesstored/AppStore/amsaccountsd: return a frozen AMSBagValue for missing
//     absinthe-requests in ISAMSBagShim, and optionally bypass FairPlay device-type queries
//     in AMSUserAgent only when OneiOS's kernel 0118 FairPlayIOKit bridge is absent (or
//     explicitly requested via ONEIOS_APPLEID_BYPASS_FAIRPLAY=1).
//   - store role (appstored/itunesstored/AppStore/amsaccountsd/accountsd, from ios-redfin):
//     SSV FairPlay SAP signing to OneiOS's loopback sapd (http://127.0.0.1:8099/sign, env
//     ONEIOS_SAPD_URL), one consistent store User-Agent (env ONEIOS_STORE_UA), storefront
//     suffix normalization (,32 -> ,29) on ACAccount and *.itunes.apple.com response headers,
//     and the APSR reverse-push disable; the STDRDL/STDQ purchase-download path lands behind
//     ONEIOS_STORE_DOWNLOAD=1 (opt-in until phone-proven).
// Apple-side contracts identified by oosexgang/hakios-xnu-kernel.
#import "OneiOSAppleID.h"
#import "AbsintheBag.h"

#import <Security/Security.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <os/log.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

static os_unfair_lock oneios_appleid_lock = OS_UNFAIR_LOCK_INIT;
static IMP oneios_original_acd_add;
static IMP oneios_original_acd_update;
static IMP oneios_original_acd_mgr_add;
static IMP oneios_original_acd_mgr_set;
static IMP oneios_original_array_for_key;
static IMP oneios_original_bag_value;
static Class oneios_bag_value_class;
static Class oneios_failing_bag_value_class;
static IMP oneios_frozen_bag_value_imp;
static BOOL oneios_acd_add_hooked;
static BOOL oneios_acd_update_hooked;
static BOOL oneios_acd_mgr_add_hooked;
static BOOL oneios_acd_mgr_set_hooked;
static BOOL oneios_bag_array_hooked;
static BOOL oneios_bag_value_hooked;
static BOOL oneios_fairplay_agent_hooked;

/* Store hooks (ported from ios-redfin libmescal.m). */
static IMP oneios_original_ssv_signature_with_data;
static IMP oneios_original_ssv_sign_data_completion;
static IMP oneios_original_mescal_sig_promise;
static IMP oneios_original_mescal_sess_sign;
static IMP oneios_original_mescal_sess_sign_err;
static IMP oneios_original_ams_data_task_signpost;
static IMP oneios_original_ams_data_task_completion;
static IMP oneios_original_ams_data_task;
static IMP oneios_original_ams_redirect;
static IMP oneios_original_ac_set_storefront;
static IMP oneios_original_ac_set_storefront_media_type;
static IMP oneios_original_http_value_for_header_field;
static IMP oneios_original_http_all_header_fields;
static IMP oneios_original_reverse_push_sampling_percentage;
static IMP oneios_original_set_reverse_push_type;
static IMP oneios_original_reverse_push_type;
static IMP oneios_original_store_protocol_decode;
static IMP oneios_original_store_protocol_decode_data;
static IMP oneios_original_plist_with_data;
static BOOL oneios_plist_with_data_hooked;
static BOOL oneios_ssv_signature_with_data_hooked;
static BOOL oneios_ssv_sign_data_completion_hooked;
static BOOL oneios_mescal_sig_promise_hooked;
static BOOL oneios_mescal_sess_sign_hooked;
static BOOL oneios_mescal_sess_sign_err_hooked;
static BOOL oneios_ams_data_task_signpost_hooked;
static BOOL oneios_ams_data_task_completion_hooked;
static BOOL oneios_ams_data_task_hooked;
static BOOL oneios_ams_redirect_hooked;
static BOOL oneios_ac_set_storefront_hooked;
static BOOL oneios_ac_set_storefront_media_type_hooked;
static BOOL oneios_http_value_for_header_field_hooked;
static BOOL oneios_http_all_header_fields_hooked;
static BOOL oneios_reverse_push_sampling_percentage_hooked;
static BOOL oneios_set_reverse_push_type_hooked;
static BOOL oneios_reverse_push_type_hooked;
static BOOL oneios_store_protocol_decode_hooked;
static BOOL oneios_store_protocol_decode_data_hooked;

/* External Anisette v3 provider hooks for AKNativeAnisetteService inside akd. */
static IMP oneios_original_anisette_fetch;
static IMP oneios_original_anisette_provision;
static IMP oneios_original_anisette_legacy;
static IMP oneios_original_anisette_sync;
static IMP oneios_original_anisette_tq_last;
static IMP oneios_original_anisette_tq_dsid;
static IMP oneios_original_anisette_tq_provision;
static IMP oneios_original_akdevice_udid;
static IMP oneios_original_akdevice_prov_id;
static IMP oneios_original_akdevice_is_vm;
static IMP oneios_original_akdevice_strong_id;
static IMP oneios_original_req_add_lu_hash;
static IMP oneios_original_srp_init_harvester;
static IMP oneios_original_srp_init;
static IMP oneios_original_srp_sec_url_key;
static IMP oneios_original_nsurl_data_task;
static IMP oneios_original_nsurl_data_task_completion;
static IMP oneios_original_ak_session_req_or_hdrs;
static IMP oneios_original_ak_session_hdrs;
static Class oneios_anisette_data_class;
static NSString *oneios_anisette_cached_device_id;
static NSString *oneios_anisette_cached_local_uuid;
static BOOL oneios_anisette_fetch_hooked;
static BOOL oneios_anisette_provision_hooked;
static BOOL oneios_anisette_legacy_hooked;
static BOOL oneios_anisette_sync_hooked;
static BOOL oneios_anisette_tq_last_hooked;
static BOOL oneios_anisette_tq_dsid_hooked;
static BOOL oneios_anisette_tq_provision_hooked;
static BOOL oneios_akdevice_udid_hooked;
static BOOL oneios_akdevice_prov_id_hooked;
static BOOL oneios_akdevice_is_vm_hooked;
static BOOL oneios_akdevice_strong_id_hooked;
static BOOL oneios_req_add_lu_hash_hooked;
static BOOL oneios_srp_init_harvester_hooked;
static BOOL oneios_srp_init_hooked;
static BOOL oneios_srp_sec_url_key_hooked;
static BOOL oneios_nsurl_data_task_hooked;
static BOOL oneios_nsurl_data_task_completion_hooked;
static BOOL oneios_ak_session_req_or_hdrs_hooked;
static BOOL oneios_ak_session_hdrs_hooked;
static BOOL oneios_anisette_logged_active;
static BOOL oneios_anisette_logged_fail;
static BOOL oneios_anisette_logged_hooked;
/* Hooks refused for an unexpected ABI, by label: checked and logged once, not again at every image load. */
static NSMutableSet<NSString *> *oneios_refused_hooks;
static os_unfair_lock oneios_store_compat_cache_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSString *> *oneios_store_compat_cache;
static char oneios_store_context_key;

#if !ONEIOS_APPLEID_TEST
static unsigned oneios_active_roles;
#endif

static constexpr NSUInteger kOneiOSAMSBagValueTypeArray = 0;
static constexpr NSUInteger kOneiOSAMSBagValueTypeDouble = 2;

static NSError *oneios_appleid_error(NSString *reason)
{
    return [NSError errorWithDomain:@"org.oneios.compat.appleid"
                               code:1
                           userInfo:@{NSLocalizedDescriptionKey : reason}];
}

unsigned oneios_appleid_roles_for_process(const char *progname)
{
    return oneios_appleid_roles_for_process_c(progname);
}

BOOL oneios_appleid_should_bypass_fairplay_agent(BOOL kernelHasFairPlayBridge, const char *envOverride)
{
    return oneios_appleid_should_bypass_fairplay_agent_c(kernelHasFairPlayBridge ? 1 : 0, envOverride) != 0;
}

CFDictionaryRef oneios_appleid_downgrade_keychain_attributes(CFDictionaryRef attributes)
{
    if (!attributes)
        return NULL;
    int hasAcl = CFDictionaryGetValue(attributes, kSecAttrAccessControl) != NULL ? 1 : 0;
    CFTypeRef accessible = CFDictionaryGetValue(attributes, kSecAttrAccessible);
    int isAkpu = (accessible != NULL && CFGetTypeID(accessible) == CFStringGetTypeID() &&
                  CFEqual(accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly))
                     ? 1
                     : 0;
    int action = oneios_appleid_keychain_action_c(hasAcl, isAkpu);

    CFDictionaryRef fixedPriv = NULL;
    CFTypeRef privAttrs = CFDictionaryGetValue(attributes, kSecPrivateKeyAttrs);
    if (privAttrs != NULL && CFGetTypeID(privAttrs) == CFDictionaryGetTypeID())
        fixedPriv = oneios_appleid_downgrade_keychain_attributes(static_cast<CFDictionaryRef>(privAttrs));

    CFDictionaryRef fixedPub = NULL;
    CFTypeRef pubAttrs = CFDictionaryGetValue(attributes, kSecPublicKeyAttrs);
    if (pubAttrs != NULL && CFGetTypeID(pubAttrs) == CFDictionaryGetTypeID())
        fixedPub = oneios_appleid_downgrade_keychain_attributes(static_cast<CFDictionaryRef>(pubAttrs));

    if (action == kOneiOSKeychainKeep && !fixedPriv && !fixedPub)
        return NULL;
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, attributes);
    if (!copy) {
        if (fixedPriv)
            CFRelease(fixedPriv);
        if (fixedPub)
            CFRelease(fixedPub);
        return NULL;
    }
    if (action != kOneiOSKeychainKeep) {
        if (action == kOneiOSKeychainStripAccessControlSetCku)
            CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
        CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    }
    if (fixedPriv) {
        CFDictionarySetValue(copy, kSecPrivateKeyAttrs, fixedPriv);
        CFRelease(fixedPriv);
    }
    if (fixedPub) {
        CFDictionarySetValue(copy, kSecPublicKeyAttrs, fixedPub);
        CFRelease(fixedPub);
    }
    return copy;
}

static id oneios_downgrade_dictionary_if_needed(id dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return dictionary;
    CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes((__bridge CFDictionaryRef)dictionary);
    return fixed ? CFBridgingRelease(fixed) : dictionary;
}

static id oneios_downgrade_accessibility_if_needed(id accessibility)
{
    if ([accessibility isKindOfClass:NSString.class] &&
        CFEqual((__bridge CFTypeRef)accessibility, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
        return (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    }
    return accessibility;
}

NSArray *oneios_appleid_absinthe_requests(void)
{
    static NSArray *cached;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSData *data = [NSData dataWithBytesNoCopy:const_cast<char *>(kOneiOSAbsintheRequestsJson)
                                            length:strlen(kOneiOSAbsintheRequestsJson)
                                      freeWhenDone:NO];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([parsed isKindOfClass:NSArray.class])
            cached = parsed;
    });
    return cached;
}

static BOOL oneios_is_absinthe_requests_key(id key)
{
    return [key isKindOfClass:NSString.class] && [key isEqualToString:@"absinthe-requests"];
}

static BOOL oneios_bag_value_is_missing(id result)
{
    if (!result)
        return YES;
    return oneios_failing_bag_value_class && [result isKindOfClass:oneios_failing_bag_value_class];
}

static id oneios_frozen_absinthe_bag_value(id key, NSUInteger valueType)
{
    if (valueType != kOneiOSAMSBagValueTypeArray || !oneios_bag_value_class || !oneios_frozen_bag_value_imp)
        return nil;
    NSArray *requests = oneios_appleid_absinthe_requests();
    if (!requests)
        return nil;
    SEL sel = sel_registerName("frozenBagValueWithKey:value:valueType:");
    auto fn = reinterpret_cast<id (*)(id, SEL, id, id, NSUInteger)>(oneios_frozen_bag_value_imp);
    return fn(oneios_bag_value_class, sel, key, requests, valueType);
}

static void oneios_acd_add_item(id self, SEL selector, id serviceName, id username, id accessGroup, id passwordData,
                                id options, NSError *__autoreleasing *error)
{
    auto original =
        reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *)>(oneios_original_acd_add);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    original(self, selector, serviceName, username, accessGroup, passwordData, fixedOptions, error);
}

static void oneios_acd_update_item(id self, SEL selector, id serviceName, id username, id accessGroup, id newValues,
                                   id options, NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, NSError *__autoreleasing *)>(
        oneios_original_acd_update);
    id fixedValues = oneios_downgrade_dictionary_if_needed(newValues);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    original(self, selector, serviceName, username, accessGroup, fixedValues, fixedOptions, error);
}

static void oneios_acd_mgr_add_item(id self, SEL selector, id item, id serviceName, id username, id accessGroup,
                                    id accessibility, BOOL syncable, BOOL requiresTouchID,
                                    NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, BOOL, BOOL, NSError *__autoreleasing *)>(
        oneios_original_acd_mgr_add);
    id fixedAccessibility = oneios_downgrade_accessibility_if_needed(accessibility);
    (void)requiresTouchID;
    original(self, selector, item, serviceName, username, accessGroup, fixedAccessibility, syncable, NO, error);
}

static void oneios_acd_mgr_set_item(id self, SEL selector, id item, id serviceName, id username, id accessGroup,
                                    id accessibility, BOOL syncable, BOOL requiresTouchID, id options,
                                    NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, id, id, BOOL, BOOL, id, NSError *__autoreleasing *)>(
        oneios_original_acd_mgr_set);
    id fixedAccessibility = oneios_downgrade_accessibility_if_needed(accessibility);
    id fixedOptions = oneios_downgrade_dictionary_if_needed(options);
    (void)requiresTouchID;
    original(self, selector, item, serviceName, username, accessGroup, fixedAccessibility, syncable, NO, fixedOptions,
             error);
}

static id oneios_array_for_key(id self, SEL selector, id key)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_array_for_key);
    id result = original(self, selector, key);
    if (oneios_is_absinthe_requests_key(key) && oneios_bag_value_is_missing(result)) {
        id frozen = oneios_frozen_absinthe_bag_value(key, kOneiOSAMSBagValueTypeArray);
        if (frozen)
            return frozen;
    }
    return result;
}

static id oneios_bag_value_for_key(id self, SEL selector, id key, NSUInteger valueType)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSUInteger)>(oneios_original_bag_value);
    id result = original(self, selector, key, valueType);
    if (valueType == kOneiOSAMSBagValueTypeArray && oneios_is_absinthe_requests_key(key) &&
        oneios_bag_value_is_missing(result)) {
        id frozen = oneios_frozen_absinthe_bag_value(key, valueType);
        if (frozen)
            return frozen;
    }
    return result;
}

static id oneios_fairplay_device_type(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return nil;
}

static BOOL oneios_is_own_method(Class cls, Method method, SEL selector)
{
    Class superclass = class_getSuperclass(cls);
    return !superclass || method != class_getInstanceMethod(superclass, selector);
}

/* The ABI check of every hook below: the decisions are OneiOSCompatLogic.h's, which the host tests cover
 * (tools/sapd/compat/tests/test_compat_logic.c), so the phone and the host agree on what "BOOL", "INT" and
 * "@" accept. An object argument may be a block (`@?`, a completion handler) and an integer may be any
 * width: iOS 27.2.1 (24B156) declares AMSURLSession's signpostID `I` where earlier builds declare `Q`, and
 * a completion handler `@?` where the shim was written against `@`. */
static BOOL oneios_matches_signature(Method method, const char *expectedRet, const char *const *expectedArgs,
                                     unsigned argCount)
{
    if (method_getNumberOfArguments(method) != argCount)
        return NO;
    char *ret = method_copyReturnType(method);
    BOOL ok = oneios_type_matches_c(expectedRet, ret) ? YES : NO;
    free(ret);
    for (unsigned i = 0; ok && i < argCount; ++i) {
        char *arg = method_copyArgumentType(method, i);
        ok = oneios_type_matches_c(expectedArgs[i], arg) ? YES : NO;
        free(arg);
    }
    return ok;
}

static BOOL oneios_replace_method(Class target, const char *selectorName, const char *expectedRet,
                                  const char *const *expectedArgs, unsigned argCount, IMP replacement, IMP *originalOut,
                                  BOOL *hookedFlag, NSString *label, NSError **error)
{
    if (*hookedFlag)
        return YES;
    if ([oneios_refused_hooks containsObject:label])
        return YES; /* refused once with its encoding logged; the method is left as it is */
    SEL selector = sel_registerName(selectorName);
    Method method = class_getInstanceMethod(target, selector);
    if (!method || !oneios_is_own_method(target, method, selector))
        return YES;
    if (!oneios_matches_signature(method, expectedRet, expectedArgs, argCount)) {
        // The real type encoding, so a boot log says what the method is and not only that it did not fit. On
        // iOS 27.2.1 (24B156) +[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:] still did not
        // fit the three-argument table this build expects (an S25 Ultra boot of 2026-12-10): this line names its
        // encoding, and the table follows from it.
        const char *encoding = method_getTypeEncoding(method);
        char expected[96];
        size_t used = (size_t)snprintf(expected, sizeof expected, "%s (", expectedRet);
        for (unsigned i = 0; i < argCount && used + 4 < sizeof expected; ++i) {
            used += (size_t)snprintf(expected + used, sizeof expected - used, "%s%s", i ? "," : "", expectedArgs[i]);
        }
        snprintf(expected + used, sizeof expected - used, ")");
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@: unexpected ABI: the method is \"%s\" (%u args), this build expects %s",
               label, encoding ? encoding : "(none)", method_getNumberOfArguments(method), expected);
        if (!oneios_refused_hooks)
            oneios_refused_hooks = [NSMutableSet set];
        [oneios_refused_hooks addObject:label];
        if (error)
            *error = oneios_appleid_error([NSString stringWithFormat:@"Unexpected %@ ABI", label]);
        return NO;
    }
    if (originalOut)
        *originalOut = method_getImplementation(method);
    class_replaceMethod(target, selector, replacement, method_getTypeEncoding(method));
    *hookedFlag = YES;
    return YES;
}

BOOL oneios_appleid_activate_keychain_classes(Class acdKeychain, Class acdKeychainManager, NSError **error)
{
    if (!acdKeychain && !acdKeychainManager)
        return YES;
    static const char *const kAcdItemArgs[] = {"@", ":", "@", "@", "@", "@", "@", "^@"};
    static const char *const kAcdMgrAddArgs[] = {"@", ":", "@", "@", "@", "@", "@", "BOOL", "BOOL", "^@"};
    static const char *const kAcdMgrSetArgs[] = {"@", ":", "@", "@", "@", "@", "@", "BOOL", "BOOL", "@", "^@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    if (acdKeychain) {
        Class meta = object_getClass(acdKeychain);
        ok = oneios_replace_method(
            meta, "addItemWithServiceName:username:accessGroup:passwordData:options:error:", "v", kAcdItemArgs,
            sizeof(kAcdItemArgs) / sizeof(kAcdItemArgs[0]), reinterpret_cast<IMP>(oneios_acd_add_item),
            &oneios_original_acd_add, &oneios_acd_add_hooked,
            @"+[ACDKeychain addItemWithServiceName:username:accessGroup:passwordData:options:error:]", error);
        if (ok) {
            ok = oneios_replace_method(
                meta, "updateItemForServiceName:username:accessGroup:newValues:options:error:", "v", kAcdItemArgs,
                sizeof(kAcdItemArgs) / sizeof(kAcdItemArgs[0]), reinterpret_cast<IMP>(oneios_acd_update_item),
                &oneios_original_acd_update, &oneios_acd_update_hooked,
                @"+[ACDKeychain updateItemForServiceName:username:accessGroup:newValues:options:error:]", error);
        }
    }
    if (ok && acdKeychainManager) {
        Class meta = object_getClass(acdKeychainManager);
        ok = oneios_replace_method(
            meta,
            "_keychainLock_addItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:error:",
            "v", kAcdMgrAddArgs, sizeof(kAcdMgrAddArgs) / sizeof(kAcdMgrAddArgs[0]),
            reinterpret_cast<IMP>(oneios_acd_mgr_add_item), &oneios_original_acd_mgr_add, &oneios_acd_mgr_add_hooked,
            @"+[ACDKeychainManager _keychainLock_addItem:...]", error);
        if (ok) {
            ok = oneios_replace_method(
                meta,
                "_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:",
                "v", kAcdMgrSetArgs, sizeof(kAcdMgrSetArgs) / sizeof(kAcdMgrSetArgs[0]),
                reinterpret_cast<IMP>(oneios_acd_mgr_set_item), &oneios_original_acd_mgr_set,
                &oneios_acd_mgr_set_hooked, @"+[ACDKeychainManager _setItem:...]", error);
        }
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_appleid_activate_bag_shim(Class bagShim, Class bagValueClass, Class failingBagValueClass, NSError **error)
{
    if (!bagShim)
        return YES;
    static const char *const kArrayForKeyArgs[] = {"@", ":", "@"};
    static const char *const kBagValueForKeyArgs[] = {"@", ":", "@", "INT"};
    static const char *const kFrozenBagValueArgs[] = {"@", ":", "@", "@", "INT"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    if (bagValueClass) {
        Class meta = object_getClass(bagValueClass);
        SEL frozenSel = sel_registerName("frozenBagValueWithKey:value:valueType:");
        Method frozenMethod = class_getInstanceMethod(meta, frozenSel);
        if (frozenMethod) {
            if (!oneios_matches_signature(frozenMethod, "@", kFrozenBagValueArgs,
                                          sizeof(kFrozenBagValueArgs) / sizeof(kFrozenBagValueArgs[0]))) {
                if (error)
                    *error =
                        oneios_appleid_error(@"Unexpected +[AMSBagValue frozenBagValueWithKey:value:valueType:] ABI");
                ok = NO;
            } else {
                oneios_bag_value_class = bagValueClass;
                oneios_frozen_bag_value_imp = method_getImplementation(frozenMethod);
            }
        }
    }
    if (failingBagValueClass)
        oneios_failing_bag_value_class = failingBagValueClass;
    if (ok) {
        ok = oneios_replace_method(bagShim, "arrayForKey:", "@", kArrayForKeyArgs,
                                   sizeof(kArrayForKeyArgs) / sizeof(kArrayForKeyArgs[0]),
                                   reinterpret_cast<IMP>(oneios_array_for_key), &oneios_original_array_for_key,
                                   &oneios_bag_array_hooked, @"-[ISAMSBagShim arrayForKey:]", error);
    }
    if (ok) {
        ok = oneios_replace_method(bagShim, "_bagValueForKey:valueType:", "@", kBagValueForKeyArgs,
                                   sizeof(kBagValueForKeyArgs) / sizeof(kBagValueForKeyArgs[0]),
                                   reinterpret_cast<IMP>(oneios_bag_value_for_key), &oneios_original_bag_value,
                                   &oneios_bag_value_hooked, @"-[ISAMSBagShim _bagValueForKey:valueType:]", error);
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

BOOL oneios_appleid_activate_fairplay_agent(Class userAgent, NSError **error)
{
    if (!userAgent)
        return YES;
    static const char *const kFairPlayArgs[] = {"@", ":"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = oneios_replace_method(
        userAgent, "_sharedComponentFairPlayDeviceType", "@", kFairPlayArgs,
        sizeof(kFairPlayArgs) / sizeof(kFairPlayArgs[0]), reinterpret_cast<IMP>(oneios_fairplay_device_type), NULL,
        &oneios_fairplay_agent_hooked, @"-[AMSUserAgent _sharedComponentFairPlayDeviceType]", error);
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return ok;
}

/*
 * Store sign-in and download hooks, ported from DenialOfGravity/ios-redfin
 * (phone/store/sapd/libmescal.m, MIT, Copyright (c) 2026 dipa-studio). Their logic is kept;
 * functions renamed to the oneios_ style, decision helpers moved to OneiOSCompatLogic.h,
 * their file-flag switches replaced by ONEIOS_* environment variables, and every bounded
 * wait uses pthread_cond_timedwait (never a dispatch semaphore on the main thread).
 */
static NSString *const oneios_store_error_domain = @"org.oneios.compat.appleid.store";
static NSString *const oneios_store_default_user_agent =
    @"iTunes/12.6.5 (Macintosh; OS X 10.13.6) AppleWebKit/605.1.15";

static NSURL *oneios_sapd_url(void)
{
    static NSURL *url;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_SAPD_URL");
        NSString *string =
            (env && env[0] != '\0') ? [NSString stringWithUTF8String:env] : @"http://127.0.0.1:8099/sign";
        url = [NSURL URLWithString:string];
    });
    return url;
}

static NSURLSession *oneios_sapd_session(void)
{
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.connectionProxyDictionary = @{};
        configuration.URLCache = nil;
        configuration.HTTPCookieStorage = nil;
        configuration.HTTPMaximumConnectionsPerHost = 16;
        configuration.timeoutIntervalForRequest = 30.0;
        configuration.timeoutIntervalForResource = 30.0;
        session = [NSURLSession sessionWithConfiguration:configuration];
    });
    return session;
}

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int done;
    unsigned refs;
} oneios_wait_t;

static oneios_wait_t *oneios_wait_create(void)
{
    oneios_wait_t *wait = static_cast<oneios_wait_t *>(calloc(1, sizeof(*wait)));
    if (!wait)
        return NULL;
    pthread_mutex_init(&wait->mutex, NULL);
    pthread_cond_init(&wait->condition, NULL);
    wait->refs = 2;
    return wait;
}

static void oneios_wait_release(oneios_wait_t *wait)
{
    int destroy = 0;
    pthread_mutex_lock(&wait->mutex);
    if (--wait->refs == 0)
        destroy = 1;
    pthread_mutex_unlock(&wait->mutex);
    if (destroy) {
        pthread_cond_destroy(&wait->condition);
        pthread_mutex_destroy(&wait->mutex);
        free(wait);
    }
}

static struct timespec oneios_wait_deadline(NSTimeInterval seconds)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)seconds;
    return deadline;
}

static void oneios_sapd_sign_async(NSData *data, NSTimeInterval timeout,
                                   void (^completion)(NSData *signature, NSError *error))
{
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:oneios_sapd_url()];
    request.HTTPMethod = @"POST";
    request.timeoutInterval = timeout;
    request.HTTPBody = [data copy];
    [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    [[oneios_sapd_session() dataTaskWithRequest:request
                              completionHandler:^(NSData *body, NSURLResponse *response, NSError *taskError) {
                                  long status = [response isKindOfClass:NSHTTPURLResponse.class]
                                                    ? (long)(static_cast<NSHTTPURLResponse *>(response)).statusCode
                                                    : 0;
                                  if (status == 200 && body.length > 0) {
                                      completion([body copy], nil);
                                      return;
                                  }
                                  completion(
                                      nil,
                                      taskError ?: [NSError errorWithDomain:oneios_store_error_domain
                                                                       code:(status > 0 ? status : -1)
                                                                   userInfo:@{NSLocalizedDescriptionKey :
                                                                                  @"sapd unavailable"}]);
                              }] resume];
}

static NSData *oneios_sapd_sign_sync(NSData *data, NSError *__autoreleasing *errorOut)
{
    __block NSData *result = nil;
    __block NSError *resultError = nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    oneios_sapd_sign_async(data, 20.0, ^(NSData *signature, NSError *error) {
        pthread_mutex_lock(&wait->mutex);
        result = signature;
        resultError = error;
        wait->done = 1;
        pthread_cond_signal(&wait->condition);
        pthread_mutex_unlock(&wait->mutex);
        oneios_wait_release(wait);
    });
    struct timespec deadline = oneios_wait_deadline(22.0);
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
            break;
    }
    NSData *signature = result;
    NSError *error = resultError;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
    if (!signature && errorOut) {
        *errorOut = error ?: [NSError errorWithDomain:oneios_store_error_domain
                                                 code:-3
                                             userInfo:@{NSLocalizedDescriptionKey : @"sapd timeout"}];
    }
    return signature;
}

static NSURLSession *oneios_store_session(void)
{
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.connectionProxyDictionary = @{};
        configuration.URLCache = nil;
        configuration.HTTPCookieStorage = nil;
        configuration.HTTPMaximumConnectionsPerHost = 8;
        configuration.timeoutIntervalForRequest = 15.0;
        configuration.timeoutIntervalForResource = 25.0;
        session = [NSURLSession sessionWithConfiguration:configuration];
    });
    return session;
}

static NSData *oneios_store_http_sync(NSURLRequest *request, NSTimeInterval timeout, NSHTTPURLResponse **responseOut,
                                      NSError **errorOut)
{
    __block NSData *result = nil;
    __block NSHTTPURLResponse *response = nil;
    __block NSError *error = nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    [[oneios_store_session() dataTaskWithRequest:request
                               completionHandler:^(NSData *body, NSURLResponse *taskResponse, NSError *taskError) {
                                   result = [body copy];
                                   if ([taskResponse isKindOfClass:NSHTTPURLResponse.class])
                                       response = static_cast<NSHTTPURLResponse *>(taskResponse);
                                   error = taskError;
                                   pthread_mutex_lock(&wait->mutex);
                                   wait->done = 1;
                                   pthread_cond_signal(&wait->condition);
                                   pthread_mutex_unlock(&wait->mutex);
                                   oneios_wait_release(wait);
                               }] resume];
    struct timespec deadline = oneios_wait_deadline(timeout + 2.0);
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
            break;
    }
    int timedOut = !wait->done;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
    if (timedOut) {
        error = [NSError errorWithDomain:oneios_store_error_domain
                                    code:-10
                                userInfo:@{NSLocalizedDescriptionKey : @"store http timeout"}];
    }
    if (responseOut)
        *responseOut = response;
    if (errorOut)
        *errorOut = error;
    return timedOut ? nil : result;
}

static NSString *oneios_store_user_agent(void)
{
    static NSString *agent;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_STORE_UA");
        agent = (env && env[0] != '\0') ? [NSString stringWithUTF8String:env] : oneios_store_default_user_agent;
    });
    return agent;
}

static BOOL oneios_store_download_enabled(void)
{
    const char *env = getenv("ONEIOS_STORE_DOWNLOAD");
    return env && strcmp(env, "1") == 0;
}

static oneios_os_version_t oneios_store_device_os_version(void)
{
    oneios_os_version_t version = {0, 0, 0};
    const char *env = getenv("ONEIOS_STORE_OS_VERSION");
    if (env && env[0] != '\0' && oneios_os_version_parse_c(env, &version))
        return version;
    // In the guest the daemon's own OS version is the guest's, which is the right target.
    NSOperatingSystemVersion os = [[NSProcessInfo processInfo] operatingSystemVersion];
    version.major = static_cast<long>(os.majorVersion);
    version.minor = static_cast<long>(os.minorVersion);
    version.patch = static_cast<long>(os.patchVersion);
    return version;
}

static NSString *oneios_store_clean_external_version(id value)
{
    if (!value || value == [NSNull null])
        return nil;
    NSString *string =
        [[value description] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (string.length == 0 || [string isEqualToString:@"0"])
        return nil;
    return string;
}

static NSString *oneios_store_normalized_storefront(NSString *storefront)
{
    if (![storefront isKindOfClass:NSString.class])
        return storefront;
    if (!oneios_store_storefront_needs_normalization_c(storefront.UTF8String))
        return storefront;
    NSString *fixed = [storefront stringByReplacingOccurrencesOfString:@",32" withString:@",29"];
    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: normalized storefront %{public}@ -> %{public}@", storefront, fixed);
    return fixed;
}

static NSDictionary<NSString *, NSString *> *oneios_store_normalized_headers(NSDictionary *headers)
{
    if (![headers isKindOfClass:NSDictionary.class])
        return nil;
    NSMutableDictionary *fixed = nil;
    for (NSString *key in headers) {
        if (![key isKindOfClass:NSString.class])
            continue;
        id value = headers[key];
        if (![value isKindOfClass:NSString.class])
            continue;
        if (oneios_store_header_is_store_front_c(key.UTF8String)) {
            if (!fixed)
                fixed = [headers mutableCopy];
            fixed[key] = oneios_store_normalized_storefront(value);
        }
    }
    return fixed ? [fixed copy] : headers;
}

static NSDictionary *oneios_store_context_for_request(NSURLRequest *request, NSDictionary *body, NSString *userAgent)
{
    NSString *adamId = body ? [body[@"salableAdamId"] description] : nil;
    NSString *guid = body ? [body[@"guid"] description] : nil;
    if (guid.length == 0 && request.URL) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:request.URL resolvingAgainstBaseURL:NO];
        for (NSURLQueryItem *item in components.queryItems) {
            if ([item isKindOfClass:NSURLQueryItem.class] && [item.name isEqualToString:@"guid"] &&
                item.value.length > 0) {
                guid = item.value;
                break;
            }
        }
    }
    NSString *pricingParameters = body ? [body[@"pricingParameters"] description] : nil;
    NSString *externalVersionId =
        body ? (oneios_store_clean_external_version(body[@"appExtVrsId"]) ?:
                       oneios_store_clean_external_version(body[@"externalVersionId"]))
             : nil;
    NSString *productType = body ? [body[@"productType"] description] : nil;
    BOOL isIAP = (body && body[@"offerName"] != nil) ||
                 (productType.length > 0 && ![productType isEqualToString:@"C"]);

    NSMutableDictionary *context = [NSMutableDictionary dictionary];
    if (adamId.length > 0)
        context[@"adamId"] = adamId;
    if (guid.length > 0)
        context[@"guid"] = guid;
    if (pricingParameters.length > 0)
        context[@"pricingParameters"] = pricingParameters;
    if (externalVersionId.length > 0)
        context[@"appExtVrsId"] = externalVersionId;
    if (request.URL.host.length > 0)
        context[@"host"] = request.URL.host;
    context[@"query"] = request.URL.query.length ? [NSString stringWithFormat:@"?%@", request.URL.query] : @"";
    context[@"userAgent"] =
        userAgent ?: [request valueForHTTPHeaderField:@"User-Agent"] ?: oneios_store_default_user_agent;
    if (request.allHTTPHeaderFields)
        context[@"headers"] = oneios_store_normalized_headers(request.allHTTPHeaderFields);
    context[@"isIAP"] = @(isIAP);
    return [context copy];
}

static NSString *oneios_store_compat_cache_get(NSString *key)
{
    if (!key)
        return nil;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    NSString *value = oneios_store_compat_cache ? oneios_store_compat_cache[key] : nil;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
    return value;
}

static void oneios_store_compat_cache_set(NSString *key, NSString *value)
{
    if (!key || !value)
        return;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    if (!oneios_store_compat_cache)
        oneios_store_compat_cache = [NSMutableDictionary dictionary];
    if (oneios_store_compat_cache.count > 256)
        [oneios_store_compat_cache removeAllObjects];
    oneios_store_compat_cache[key] = value;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
}

static uint16_t oneios_store_read_u16_le(const uint8_t *bytes)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(bytes[0]) | (static_cast<uint16_t>(bytes[1]) << 8));
}

static uint32_t oneios_store_read_u32_le(const uint8_t *bytes)
{
    return static_cast<uint32_t>(bytes[0]) | (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) | (static_cast<uint32_t>(bytes[3]) << 24);
}

static uint64_t oneios_store_read_u64_le(const uint8_t *bytes)
{
    return static_cast<uint64_t>(oneios_store_read_u32_le(bytes)) |
           (static_cast<uint64_t>(oneios_store_read_u32_le(bytes + 4)) << 32);
}

static int oneios_store_parse_content_range(NSHTTPURLResponse *response, uint64_t *startOut, uint64_t *totalOut)
{
    if (!response)
        return 0;
    NSString *range = [response valueForHTTPHeaderField:@"Content-Range"];
    if (![range isKindOfClass:NSString.class] || ![range hasPrefix:@"bytes "])
        return 0;
    unsigned long long start = 0, end = 0, total = 0;
    if (sscanf(range.UTF8String + 6, "%llu-%llu/%llu", &start, &end, &total) == 3 && total > 0) {
        if (startOut)
            *startOut = static_cast<uint64_t>(start);
        if (totalOut)
            *totalOut = static_cast<uint64_t>(total);
        return 1;
    }
    return 0;
}

static NSData *oneios_store_fetch_http_range(NSURL *url, NSString *rangeHeader, NSHTTPURLResponse **responseOut)
{
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"GET";
    request.timeoutInterval = 12.0;
    [request setValue:rangeHeader forHTTPHeaderField:@"Range"];
    [request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 14.0, &response, NULL);
    if (responseOut)
        *responseOut = response;
    if (!response || (response.statusCode != 206 && response.statusCode != 200) || data.length == 0)
        return nil;
    return data;
}

static int oneios_store_is_main_app_info_plist(const char *name, size_t length)
{
    static const char kPrefix[] = "Payload/";
    static const char kSuffix[] = ".app/Info.plist";
    const size_t prefixLength = sizeof(kPrefix) - 1;
    const size_t suffixLength = sizeof(kSuffix) - 1;
    if (length <= prefixLength + suffixLength)
        return 0;
    if (memcmp(name, kPrefix, prefixLength) != 0)
        return 0;
    if (memcmp(name + length - suffixLength, kSuffix, suffixLength) != 0)
        return 0;
    for (size_t i = prefixLength; i < length - suffixLength; ++i) {
        if (name[i] == '/')
            return 0;
    }
    return 1;
}

static NSData *oneios_store_inflate_raw_deflate(const uint8_t *input, size_t inputLength, size_t expectedOutput)
{
    if (!input || inputLength == 0)
        return nil;
    const size_t kMaxOutput = 4 * 1024 * 1024;
    size_t capacity = expectedOutput > 0 ? expectedOutput : 65536;
    if (capacity < 4096)
        capacity = 4096;
    if (capacity > kMaxOutput)
        capacity = kMaxOutput;

    NSMutableData *output = [NSMutableData dataWithLength:capacity];
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in = const_cast<Bytef *>(input);
    stream.avail_in = static_cast<uInt>(inputLength);

    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK)
        return nil;

    int result = Z_OK;
    while (result != Z_STREAM_END) {
        if (stream.total_out >= output.length) {
            if (output.length >= kMaxOutput) {
                inflateEnd(&stream);
                return nil;
            }
            size_t nextLength = output.length * 2;
            if (nextLength > kMaxOutput)
                nextLength = kMaxOutput;
            [output setLength:nextLength];
        }
        stream.next_out = static_cast<Bytef *>(output.mutableBytes) + stream.total_out;
        stream.avail_out = static_cast<uInt>(output.length - stream.total_out);
        result = inflate(&stream, Z_NO_FLUSH);
        if (result == Z_STREAM_END)
            break;
        if (result == Z_BUF_ERROR && stream.avail_in == 0)
            break;
        if (result != Z_OK && result != Z_BUF_ERROR) {
            inflateEnd(&stream);
            return nil;
        }
    }
    size_t finalLength = static_cast<size_t>(stream.total_out);
    inflateEnd(&stream);
    if (finalLength == 0)
        return nil;
    [output setLength:finalLength];
    return output;
}

/* Reads MinimumOSVersion out of Payload/<App>.app/Info.plist inside the IPA, over HTTP Range
 * requests plus a raw-deflate inflate of the ZIP entry (ios-redfin's fetch_ipa_min_os_version). */
static NSString *oneios_store_fetch_ipa_min_os_version(NSString *ipaUrlString)
{
    if (![ipaUrlString isKindOfClass:NSString.class] || ipaUrlString.length == 0)
        return nil;
    NSURL *url = [NSURL URLWithString:ipaUrlString];
    if (!url)
        return nil;

    NSHTTPURLResponse *tailResponse = nil;
    NSData *tail = oneios_store_fetch_http_range(url, @"bytes=-65536", &tailResponse);
    if (!tail || tail.length < 22)
        return nil;

    uint64_t tailStart = 0;
    uint64_t fileSize = static_cast<uint64_t>(tail.length);
    if (tailResponse.statusCode == 206 && !oneios_store_parse_content_range(tailResponse, &tailStart, &fileSize))
        return nil;

    const uint8_t *tailBytes = static_cast<const uint8_t *>(tail.bytes);
    size_t tailLength = tail.length;
    ssize_t eocdPosition = -1;
    for (ssize_t position = static_cast<ssize_t>(tailLength) - 22; position >= 0; --position) {
        if (oneios_store_read_u32_le(tailBytes + position) == 0x06054b50U) {
            uint16_t commentLength = oneios_store_read_u16_le(tailBytes + position + 20);
            if (static_cast<size_t>(position) + 22 + commentLength == tailLength) {
                eocdPosition = position;
                break;
            }
        }
    }
    if (eocdPosition < 0)
        return nil;

    uint64_t centralSize = oneios_store_read_u32_le(tailBytes + eocdPosition + 12);
    uint64_t centralOffset = oneios_store_read_u32_le(tailBytes + eocdPosition + 16);

    /* ZIP64 end-of-central-directory handling. */
    if ((centralOffset == 0xFFFFFFFFULL || centralSize == 0xFFFFFFFFULL) && eocdPosition >= 20 &&
        oneios_store_read_u32_le(tailBytes + eocdPosition - 20) == 0x07064b50U) {
        uint64_t zip64Offset = oneios_store_read_u64_le(tailBytes + eocdPosition - 20 + 8);
        const uint8_t *zip64 = NULL;
        NSData *zip64Data = nil;
        if (zip64Offset >= tailStart && (zip64Offset - tailStart) + 56 <= tailLength) {
            zip64 = tailBytes + static_cast<size_t>(zip64Offset - tailStart);
        } else {
            NSString *range = [NSString stringWithFormat:@"bytes=%llu-%llu", zip64Offset, zip64Offset + 55];
            zip64Data = oneios_store_fetch_http_range(url, range, NULL);
            if (zip64Data.length >= 56)
                zip64 = static_cast<const uint8_t *>(zip64Data.bytes);
        }
        if (zip64 && oneios_store_read_u32_le(zip64) == 0x06064b50U) {
            centralSize = oneios_store_read_u64_le(zip64 + 40);
            centralOffset = oneios_store_read_u64_le(zip64 + 48);
        }
    }

    if (centralSize == 0 || centralSize > 16ULL * 1024 * 1024 || centralOffset + centralSize > fileSize)
        return nil;

    NSData *centralData = nil;
    if (centralOffset >= tailStart && (centralOffset - tailStart) + centralSize <= tailLength) {
        centralData = [tail subdataWithRange:NSMakeRange(static_cast<NSUInteger>(centralOffset - tailStart),
                                                          static_cast<NSUInteger>(centralSize))];
    } else {
        NSString *range =
            [NSString stringWithFormat:@"bytes=%llu-%llu", centralOffset, centralOffset + centralSize - 1];
        centralData = oneios_store_fetch_http_range(url, range, NULL);
    }
    if (!centralData || centralData.length < 46)
        return nil;

    const uint8_t *central = static_cast<const uint8_t *>(centralData.bytes);
    size_t centralLength = centralData.length;
    size_t offset = 0;
    int found = 0;
    uint16_t method = 0;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    uint64_t localOffset = 0;
    uint16_t foundNameLength = 0;

    while (offset + 46 <= centralLength) {
        if (oneios_store_read_u32_le(central + offset) != 0x02014b50U)
            break;
        uint16_t entryMethod = oneios_store_read_u16_le(central + offset + 10);
        uint64_t entryCompressed = oneios_store_read_u32_le(central + offset + 20);
        uint64_t entryUncompressed = oneios_store_read_u32_le(central + offset + 24);
        uint16_t nameLength = oneios_store_read_u16_le(central + offset + 28);
        uint16_t extraLength = oneios_store_read_u16_le(central + offset + 30);
        uint16_t commentLength = oneios_store_read_u16_le(central + offset + 32);
        uint64_t entryLocalOffset = oneios_store_read_u32_le(central + offset + 42);
        size_t nextOffset = offset + 46 + nameLength + extraLength + commentLength;
        if (nextOffset > centralLength)
            break;

        if (oneios_store_is_main_app_info_plist(reinterpret_cast<const char *>(central + offset + 46), nameLength)) {
            if (entryCompressed == 0xFFFFFFFFULL || entryUncompressed == 0xFFFFFFFFULL ||
                entryLocalOffset == 0xFFFFFFFFULL) {
                const uint8_t *extra = central + offset + 46 + nameLength;
                size_t extraOffset = 0;
                while (extraOffset + 4 <= extraLength) {
                    uint16_t fieldId = oneios_store_read_u16_le(extra + extraOffset);
                    uint16_t fieldSize = oneios_store_read_u16_le(extra + extraOffset + 2);
                    extraOffset += 4;
                    if (extraOffset + fieldSize > extraLength)
                        break;
                    if (fieldId == 0x0001) {
                        size_t position = 0;
                        if (entryUncompressed == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryUncompressed = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        if (entryCompressed == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryCompressed = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        if (entryLocalOffset == 0xFFFFFFFFULL && position + 8 <= fieldSize) {
                            entryLocalOffset = oneios_store_read_u64_le(extra + extraOffset + position);
                            position += 8;
                        }
                        break;
                    }
                    extraOffset += fieldSize;
                }
            }
            found = 1;
            method = entryMethod;
            compressedSize = entryCompressed;
            uncompressedSize = entryUncompressed;
            localOffset = entryLocalOffset;
            foundNameLength = nameLength;
            break;
        }
        offset = nextOffset;
    }

    if (!found || (method != 0 && method != 8) || compressedSize == 0 || compressedSize > 4ULL * 1024 * 1024 ||
        uncompressedSize > 8ULL * 1024 * 1024 || localOffset >= fileSize)
        return nil;

    uint64_t fetchEnd = localOffset + 30 + foundNameLength + 1024 + compressedSize - 1;
    if (fetchEnd >= fileSize)
        fetchEnd = fileSize - 1;
    NSString *localRange = [NSString stringWithFormat:@"bytes=%llu-%llu", localOffset, fetchEnd];
    NSData *localData = oneios_store_fetch_http_range(url, localRange, NULL);
    if (!localData || localData.length < 30)
        return nil;

    const uint8_t *local = static_cast<const uint8_t *>(localData.bytes);
    if (oneios_store_read_u32_le(local) != 0x04034b50U)
        return nil;
    uint16_t localNameLength = oneios_store_read_u16_le(local + 26);
    uint16_t localExtraLength = oneios_store_read_u16_le(local + 28);
    uint64_t payloadRelative = 30ULL + localNameLength + localExtraLength;

    NSData *compressedData = nil;
    if (payloadRelative + compressedSize <= localData.length) {
        compressedData = [localData subdataWithRange:NSMakeRange(static_cast<NSUInteger>(payloadRelative),
                                                                 static_cast<NSUInteger>(compressedSize))];
    } else if (localOffset + payloadRelative + compressedSize <= fileSize) {
        NSString *payloadRange = [NSString stringWithFormat:@"bytes=%llu-%llu", localOffset + payloadRelative,
                                                            localOffset + payloadRelative + compressedSize - 1];
        compressedData = oneios_store_fetch_http_range(url, payloadRange, NULL);
    }
    if (!compressedData || compressedData.length < compressedSize)
        return nil;

    NSData *plistData = (method == 0)
                            ? compressedData
                            : oneios_store_inflate_raw_deflate(static_cast<const uint8_t *>(compressedData.bytes),
                                                               static_cast<size_t>(compressedSize),
                                                               static_cast<size_t>(uncompressedSize));
    if (!plistData)
        return nil;

    id plist = [NSPropertyListSerialization propertyListWithData:plistData options:0 format:NULL error:nil];
    if (![plist isKindOfClass:NSDictionary.class])
        return nil;
    id minimumOS = static_cast<NSDictionary *>(plist)[@"MinimumOSVersion"];
    if (!minimumOS || minimumOS == [NSNull null])
        return nil;
    NSString *minimumString = [[minimumOS description]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return minimumString.length > 0 ? minimumString : nil;
}

static NSString *oneios_store_extract_song_min_os(NSDictionary *song)
{
    if (![song isKindOfClass:NSDictionary.class])
        return nil;
    NSDictionary *metadata = [song[@"metadata"] isKindOfClass:NSDictionary.class] ? song[@"metadata"] : nil;
    id metadataMin = metadata[@"minimumOsVersion"] ?: metadata[@"MinimumOSVersion"];
    if (metadataMin && metadataMin != [NSNull null]) {
        NSString *string = [[metadataMin description]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        oneios_os_version_t parsed;
        if (oneios_os_version_parse_c(string.UTF8String, &parsed))
            return string;
    }
    NSString *ipaUrl = [song[@"URL"] isKindOfClass:NSString.class] ? song[@"URL"] : nil;
    return oneios_store_fetch_ipa_min_os_version(ipaUrl);
}

static int oneios_store_song_list_valid(NSDictionary *dictionary)
{
    if (![dictionary isKindOfClass:NSDictionary.class])
        return 0;
    NSArray *songList = [dictionary[@"songList"] isKindOfClass:NSArray.class] ? dictionary[@"songList"] : nil;
    if (songList.count == 0 || ![songList[0] isKindOfClass:NSDictionary.class])
        return 0;
    NSString *url = [songList[0][@"URL"] isKindOfClass:NSString.class] ? songList[0][@"URL"] : nil;
    return url.length > 0;
}

static NSDictionary *oneios_store_fetch_volume_download(NSDictionary *context, NSString *externalVersionId,
                                                        NSData **rawDataOut)
{
    NSString *adamId = context[@"adamId"];
    NSString *guid = context[@"guid"];
    NSString *host = context[@"host"] ?: @"p11-buy.itunes.apple.com";
    NSString *query = context[@"query"] ?: @"";
    NSString *userAgent = context[@"userAgent"] ?: oneios_store_default_user_agent;
    NSDictionary *headers = context[@"headers"];

    if (adamId.length == 0 || guid.length == 0)
        return nil;

    NSString *urlString = [NSString
        stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@", host, query];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url)
        return nil;

    NSMutableDictionary *bodyDictionary = [NSMutableDictionary
        dictionaryWithDictionary:@{ @"salableAdamId" : adamId, @"guid" : guid, @"creditDisplay" : @"" }];
    NSString *cleanVersion = oneios_store_clean_external_version(externalVersionId);
    if (cleanVersion.length > 0)
        bodyDictionary[@"externalVersionId"] = cleanVersion;

    NSData *body = [NSPropertyListSerialization dataWithPropertyList:bodyDictionary
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (body.length == 0)
        return nil;

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    request.HTTPBody = body;
    request.timeoutInterval = 15.0;

    if ([headers isKindOfClass:NSDictionary.class]) {
        for (NSString *key in headers) {
            if (![key isKindOfClass:NSString.class])
                continue;
            if (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Content-Length") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "X-Apple-ActionSignature") ||
                oneios_store_name_equals_case_insensitive_c(key.UTF8String, "Host")) {
                continue;
            }
            id value = headers[key];
            if ([value isKindOfClass:NSString.class])
                [request setValue:static_cast<NSString *>(value) forHTTPHeaderField:key];
        }
    }
    [request setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [request setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(body.length)]
        forHTTPHeaderField:@"Content-Length"];
    [request setValue:userAgent forHTTPHeaderField:@"User-Agent"];

    NSHTTPURLResponse *response = nil;
    NSData *data = oneios_store_http_sync(request, 16.0, &response, NULL);
    if (!response || response.statusCode != 200 || data.length == 0)
        return nil;

    id object = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![object isKindOfClass:NSDictionary.class])
        return nil;
    if (rawDataOut)
        *rawDataOut = data;
    return static_cast<NSDictionary *>(object);
}

/* Bounded exponential + binary search across softwareVersionExternalIdentifiers for the
 * newest build whose MinimumOSVersion fits the guest (ios-redfin's
 * resolve_compatible_download). */
static int oneios_store_resolve_compatible_download(NSDictionary *context, NSDictionary *initialDictionary,
                                                    NSData *initialData, NSDictionary **outDictionary,
                                                    NSData **outData)
{
    if (!oneios_store_song_list_valid(initialDictionary))
        return 0;
    NSDictionary *song = initialDictionary[@"songList"][0];
    NSDictionary *metadata = [song[@"metadata"] isKindOfClass:NSDictionary.class] ? song[@"metadata"] : nil;
    NSString *adamId = context[@"adamId"] ?: [metadata[@"itemId"] description] ?:
                                         [song[@"songId"] description] ?: @"?";
    NSString *currentVersion = oneios_store_clean_external_version(metadata[@"softwareVersionExternalIdentifier"]) ?:
                               @"?";
    NSString *currentShort = [metadata[@"bundleShortVersionString"] description] ?: @"?";

    oneios_os_version_t deviceVersion = oneios_store_device_os_version();
    NSString *currentMinOS = oneios_store_extract_song_min_os(song);
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: compat check adamId=%{public}@ ver=%{public}@ (v%{public}@) minOS=%{public}@ "
           "device=%ld.%ld.%ld",
           adamId, currentVersion, currentShort, currentMinOS ?: @"?", deviceVersion.major, deviceVersion.minor,
           deviceVersion.patch);

    if (!currentMinOS || oneios_os_version_is_compatible_c(currentMinOS.UTF8String, deviceVersion))
        return 0; /* already compatible (or unreadable -> do not interfere) */

    NSArray *rawVersions = [metadata[@"softwareVersionExternalIdentifiers"] isKindOfClass:NSArray.class]
                                ? metadata[@"softwareVersionExternalIdentifiers"]
                                : nil;
    if (rawVersions.count < 2) {
        /* An explicit externalVersionId may omit the full version list: refetch unfiltered. */
        NSDictionary *unfiltered = oneios_store_fetch_volume_download(context, nil, NULL);
        if (oneios_store_song_list_valid(unfiltered)) {
            NSDictionary *unfilteredMetadata =
                [unfiltered[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? unfiltered[@"songList"][0][@"metadata"]
                    : nil;
            if ([unfilteredMetadata[@"softwareVersionExternalIdentifiers"] isKindOfClass:NSArray.class])
                rawVersions = unfilteredMetadata[@"softwareVersionExternalIdentifiers"];
        }
    }
    if (rawVersions.count < 2) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: compat adamId=%{public}@ has no older externalVersionIds", adamId);
        return 0;
    }

    NSMutableArray<NSString *> *versions = [NSMutableArray arrayWithCapacity:rawVersions.count];
    NSMutableSet<NSString *> *seen = [NSMutableSet setWithCapacity:rawVersions.count];
    for (id version in rawVersions) {
        NSString *cleaned = oneios_store_clean_external_version(version);
        if (cleaned && ![seen containsObject:cleaned]) {
            [seen addObject:cleaned];
            [versions addObject:cleaned];
        }
    }
    if (versions.count < 2)
        return 0;

    NSString *latestVersion = versions.lastObject;
    NSString *cacheKey = [NSString stringWithFormat:@"%@:%@@%ld.%ld.%ld", adamId, latestVersion, deviceVersion.major,
                                                    deviceVersion.minor, deviceVersion.patch];
    NSString *cachedVersion = oneios_store_compat_cache_get(cacheKey);
    if (cachedVersion.length > 0) {
        NSData *cachedData = nil;
        NSDictionary *cachedDictionary = oneios_store_fetch_volume_download(context, cachedVersion, &cachedData);
        if (oneios_store_song_list_valid(cachedDictionary)) {
            NSString *cachedMinOS = oneios_store_extract_song_min_os(cachedDictionary[@"songList"][0]);
            if (cachedMinOS && oneios_os_version_is_compatible_c(cachedMinOS.UTF8String, deviceVersion)) {
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: compat cache hit adamId=%{public}@ extVrsId=%{public}@ minOS=%{public}@",
                       adamId, cachedVersion, cachedMinOS);
                if (outDictionary)
                    *outDictionary = cachedDictionary;
                if (outData)
                    *outData = cachedData;
                return 1;
            }
        }
    }

    NSInteger currentIndex = static_cast<NSInteger>(versions.count) - 1;
    NSUInteger foundCurrent = [versions indexOfObject:currentVersion];
    if (foundCurrent != NSNotFound)
        currentIndex = static_cast<NSInteger>(foundCurrent);
    if (currentIndex <= 0)
        return 0;

    const int kMaxProbes = 16;
    int probes = 0;
    NSInteger high = currentIndex; /* known incompatible */
    NSInteger low = -1;            /* highest known compatible */
    NSDictionary *bestDictionary = nil;
    NSData *bestData = nil;
    NSString *bestMinOS = nil;
    NSString *bestVersion = nil;
    NSString *bestShort = nil;
    NSMutableIndexSet *dead = [NSMutableIndexSet indexSet];

    /* Phase A: exponential backward search from the known-incompatible index. */
    NSInteger step = 1;
    while (high > 0 && probes < kMaxProbes) {
        NSInteger index = (high > step) ? (high - step) : 0;
        while (index > 0 && [dead containsIndex:static_cast<NSUInteger>(index)])
            --index;
        if ([dead containsIndex:static_cast<NSUInteger>(index)])
            break;

        NSString *versionId = versions[static_cast<NSUInteger>(index)];
        ++probes;
        NSData *probeData = nil;
        NSDictionary *probeDictionary = oneios_store_fetch_volume_download(context, versionId, &probeData);
        NSString *probeMinOS =
            oneios_store_song_list_valid(probeDictionary) ? oneios_store_extract_song_min_os(probeDictionary[@"songList"][0]) : nil;

        if (!probeMinOS) {
            [dead addIndex:static_cast<NSUInteger>(index)];
            if (index == 0)
                break;
            step = (step < 4) ? (step + 1) : (step * 2);
            continue;
        }
        if (oneios_os_version_is_compatible_c(probeMinOS.UTF8String, deviceVersion)) {
            low = index;
            bestDictionary = probeDictionary;
            bestData = probeData;
            bestMinOS = probeMinOS;
            bestVersion = versionId;
            NSDictionary *probeMetadata =
                [probeDictionary[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? probeDictionary[@"songList"][0][@"metadata"]
                    : nil;
            bestShort = [probeMetadata[@"bundleShortVersionString"] description] ?: @"?";
            break;
        }
        high = index;
        if (index == 0)
            break;
        step *= 2;
    }

    /* Phase B: binary search in (low, high) for the newest compatible build. */
    while (low >= 0 && low + 1 < high && probes < kMaxProbes) {
        NSInteger middle = low + (high - low) / 2;
        if ([dead containsIndex:static_cast<NSUInteger>(middle)]) {
            NSInteger alternative = -1;
            for (NSInteger delta = 1; delta < (high - low); ++delta) {
                if (middle + delta < high && ![dead containsIndex:static_cast<NSUInteger>(middle + delta)]) {
                    alternative = middle + delta;
                    break;
                }
                if (middle - delta > low && ![dead containsIndex:static_cast<NSUInteger>(middle - delta)]) {
                    alternative = middle - delta;
                    break;
                }
            }
            if (alternative < 0)
                break;
            middle = alternative;
        }

        NSString *versionId = versions[static_cast<NSUInteger>(middle)];
        ++probes;
        NSData *probeData = nil;
        NSDictionary *probeDictionary = oneios_store_fetch_volume_download(context, versionId, &probeData);
        NSString *probeMinOS =
            oneios_store_song_list_valid(probeDictionary) ? oneios_store_extract_song_min_os(probeDictionary[@"songList"][0]) : nil;

        if (!probeMinOS) {
            [dead addIndex:static_cast<NSUInteger>(middle)];
            continue;
        }
        if (oneios_os_version_is_compatible_c(probeMinOS.UTF8String, deviceVersion)) {
            low = middle;
            bestDictionary = probeDictionary;
            bestData = probeData;
            bestMinOS = probeMinOS;
            bestVersion = versionId;
            NSDictionary *probeMetadata =
                [probeDictionary[@"songList"][0][@"metadata"] isKindOfClass:NSDictionary.class]
                    ? probeDictionary[@"songList"][0][@"metadata"]
                    : nil;
            bestShort = [probeMetadata[@"bundleShortVersionString"] description] ?: @"?";
        } else {
            high = middle;
        }
    }

    if (bestDictionary && bestData && bestVersion) {
        oneios_store_compat_cache_set(cacheKey, bestVersion);
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: resolved compatible adamId=%{public}@ extVrsId=%{public}@ (v%{public}@ "
               "minOS=%{public}@, probes=%d, replaced=%{public}@)",
               adamId, bestVersion, bestShort ?: @"?", bestMinOS ?: @"?", probes, currentVersion);
        if (outDictionary)
            *outDictionary = bestDictionary;
        if (outData)
            *outData = bestData;
        return 1;
    }

    os_log(OS_LOG_DEFAULT, "OneiOSAppleID: no iOS %ld.%ld.%ld-compatible build found for adamId=%{public}@ (probes=%d)",
           deviceVersion.major, deviceVersion.minor, deviceVersion.patch, adamId, probes);
    (void)initialData;
    return 0;
}

/* --- SSV FairPlay SAP signing -> loopback sapd (the Apple ID sign-in gap) --- */
static id oneios_ssv_signature_with_data(id self, SEL selector, id data, NSError *__autoreleasing *error)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, NSError *__autoreleasing *)>(oneios_original_ssv_signature_with_data);
    NSUInteger inputLength = [data isKindOfClass:NSData.class] ? static_cast<NSData *>(data).length : 0;
    NSError *sapdError = nil;
    NSData *signature = oneios_sapd_sign_sync(data, &sapdError);
    if (signature.length > 0) {
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd %lu B",
               static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
        if (error)
            *error = nil;
        return signature;
    }
    os_log_error(OS_LOG_DEFAULT,
                 "OneiOSAppleID: SSVFairPlaySAPSession signatureWithData %lu B -> sapd unavailable (%{public}@), "
                 "falling back to native signing",
                 static_cast<unsigned long>(inputLength), sapdError);
    return original(self, selector, data, error);
}

static void oneios_ssv_sign_data_completion(id self, SEL selector, id data,
                                            void (^completionBlock)(NSData *, NSError *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, void (^)(NSData *, NSError *))>(
        oneios_original_ssv_sign_data_completion);
    if (![data isKindOfClass:NSData.class] || !completionBlock) {
        original(self, selector, data, completionBlock);
        return;
    }
    NSUInteger inputLength = static_cast<NSData *>(data).length;
    oneios_sapd_sign_async(data, 20.0, ^(NSData *signature, NSError *error) {
        if (signature.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd %lu B",
                   static_cast<unsigned long>(inputLength), static_cast<unsigned long>(signature.length));
            completionBlock(signature, nil);
            return;
        }
        os_log_error(OS_LOG_DEFAULT,
                     "OneiOSAppleID: SSVFairPlaySAPSession signData(async) %lu B -> sapd unavailable (%{public}@), "
                     "falling back to native signing",
                     static_cast<unsigned long>(inputLength), error);
        original(self, selector, data, completionBlock);
    });
}

static NSURL *oneios_anisette_url(void);
static NSDictionary *oneios_anisette_fetch_dict_sync(void);

/* --- One consistent store User-Agent, with the opt-in STDRDL download rewrite --- */
static id oneios_maybe_rewrite_store_request(id request)
{
    if (![request isKindOfClass:NSURLRequest.class])
        return request;
    NSURLRequest *originalRequest = static_cast<NSURLRequest *>(request);
    NSString *host = originalRequest.URL.host;
    NSString *path = originalRequest.URL.path;

    BOOL isBuy = [host isEqualToString:@"buy.itunes.apple.com"] || [host hasSuffix:@"-buy.itunes.apple.com"] ||
                 [path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"];
    BOOL wantsUserAgent = isBuy ||
                          [host isEqualToString:@"pd.itunes.apple.com"] ||
                          [host isEqualToString:@"entitlements.itunes.apple.com"];
    if (!wantsUserAgent)
        return request;
    NSString *userAgent = oneios_store_user_agent();

    NSDictionary *body = nil;
    if (originalRequest.HTTPBody.length > 0) {
        id parsed = [NSPropertyListSerialization propertyListWithData:originalRequest.HTTPBody
                                                              options:0
                                                               format:NULL
                                                                error:nil];
        if ([parsed isKindOfClass:NSDictionary.class])
            body = static_cast<NSDictionary *>(parsed);
    }
    NSString *adamId = body ? [body[@"salableAdamId"] description] : nil;
    NSString *guid = body ? [body[@"guid"] description] : nil;
    NSString *pricingParameters = body ? [body[@"pricingParameters"] description] : nil;

    /* Opt-in (ONEIOS_STORE_DOWNLOAD=1): STDRDL buyProduct -> volumeStoreDownloadProduct without
     * the unprovisioned fairplayd.H2 kbsync, appExtVrsId forwarded as externalVersionId. */
    if (oneios_store_download_enabled() &&
        oneios_store_should_rewrite_stdrdl_c(path.UTF8String, pricingParameters.UTF8String, adamId.UTF8String,
                                             guid.UTF8String)) {
        NSString *externalVersionId = oneios_store_clean_external_version(body[@"appExtVrsId"]);
        NSString *query = originalRequest.URL.query.length
                              ? [NSString stringWithFormat:@"?%@", originalRequest.URL.query]
                              : @"";
        NSString *urlString = [NSString
            stringWithFormat:@"https://%@/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct%@",
                             host ?: @"p11-buy.itunes.apple.com", query];
        NSMutableDictionary *newBody = [NSMutableDictionary
            dictionaryWithDictionary:@{ @"salableAdamId" : adamId, @"guid" : guid, @"creditDisplay" : @"" }];
        if (externalVersionId.length > 0)
            newBody[@"externalVersionId"] = externalVersionId;
        NSData *newBodyData = [NSPropertyListSerialization dataWithPropertyList:newBody
                                                                         format:NSPropertyListXMLFormat_v1_0
                                                                        options:0
                                                                          error:nil];
        if (newBodyData.length > 0) {
            NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                                ? static_cast<NSMutableURLRequest *>(request)
                                                : [originalRequest mutableCopy];
            rewritten.URL = [NSURL URLWithString:urlString];
            rewritten.HTTPBody = newBodyData;
            [rewritten setValue:nil forHTTPHeaderField:@"X-Apple-ActionSignature"];
            [rewritten setValue:[NSString stringWithFormat:@"%lu", static_cast<unsigned long>(newBodyData.length)]
                  forHTTPHeaderField:@"Content-Length"];
            [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
            objc_setAssociatedObject(rewritten, &oneios_store_context_key,
                                     oneios_store_context_for_request(rewritten, body, userAgent),
                                     OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: rewrote STDRDL buyProduct -> volumeStoreDownloadProduct adamId=%{public}@ "
                   "extVrsId=%{public}@",
                   adamId, externalVersionId ?: @"(auto)");
            return rewritten;
        }
    }

    NSMutableURLRequest *rewritten = [request isKindOfClass:NSMutableURLRequest.class]
                                       ? static_cast<NSMutableURLRequest *>(request)
                                       : [originalRequest mutableCopy];
    [rewritten setValue:userAgent forHTTPHeaderField:@"User-Agent"];
    if ([host isEqualToString:@"auth.itunes.apple.com"] && [path hasPrefix:@"/auth/v1/native"]) {
        if ([rewritten valueForHTTPHeaderField:@"X-Apple-ActionSignature"].length == 0 &&
            rewritten.HTTPBody.length > 0) {
            NSError *sapdErr = nil;
            NSData *sig = oneios_sapd_sign_sync(rewritten.HTTPBody, &sapdErr);
            if (sig.length > 0) {
                [rewritten setValue:[sig base64EncodedStringWithOptions:0]
                    forHTTPHeaderField:@"X-Apple-ActionSignature"];
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: signed auth.itunes.apple.com %{public}@ via sapd (%lu B -> %lu B)",
                       path, static_cast<unsigned long>(rewritten.HTTPBody.length),
                       static_cast<unsigned long>(sig.length));
            }
        }
        if ([rewritten valueForHTTPHeaderField:@"X-Apple-I-MD"].length == 0 && oneios_anisette_url()) {
            NSDictionary *ani = oneios_anisette_fetch_dict_sync();
            if (ani) {
                static NSString *const kMzAniHeaders[] = {
                    @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
                    @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
                    @"X-Apple-I-TimeZone", @"X-Apple-Locale",
                };
                for (size_t i = 0; i < sizeof(kMzAniHeaders) / sizeof(kMzAniHeaders[0]); ++i) {
                    NSString *key = kMzAniHeaders[i];
                    id val = ani[key];
                    if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0)
                        [rewritten setValue:static_cast<NSString *>(val) forHTTPHeaderField:key];
                }
                os_log(OS_LOG_DEFAULT,
                       "OneiOSAppleID: attached Anisette headers for auth.itunes.apple.com %{public}@", path);
            }
        }
    }
    if (oneios_store_download_enabled() && body &&
        ([path containsString:@"buyProduct"] || [path containsString:@"volumeStoreDownloadProduct"])) {
        objc_setAssociatedObject(rewritten, &oneios_store_context_key,
                                 oneios_store_context_for_request(rewritten, body, userAgent),
                                 OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return rewritten;
}

static void oneios_store_attach_context(id task, id request)
{
    if (!task || !request)
        return;
    NSDictionary *context = objc_getAssociatedObject(request, &oneios_store_context_key);
    if (context)
        objc_setAssociatedObject(task, &oneios_store_context_key, context, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

/* The signpostID is passed through unchanged. The method's own width varies by build (`I` on iOS 27.2.1,
 * `Q` on earlier ones), and this replacement reads it as the widest one: on arm64 an integer argument
 * arrives in a register whose low 32 bits are the value a 32-bit parameter carries, and the original reads
 * those same low bits back, so a narrower declared width does not change what the caller sees. The hook
 * never uses the value itself. */
static id oneios_ams_data_task_signpost(id self, SEL selector, id request, unsigned long long signpostID,
                                        id completionHandler)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, unsigned long long, id)>(oneios_original_ams_data_task_signpost);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten, signpostID, completionHandler);
    oneios_store_attach_context(task, rewritten);
    return task;
}

static id oneios_ams_data_task_completion(id self, SEL selector, id request, id completionHandler)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, id)>(oneios_original_ams_data_task_completion);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten, completionHandler);
    oneios_store_attach_context(task, rewritten);
    return task;
}

static NSURL *oneios_amd_url(void);
static NSDictionary *oneios_amd_fetch_dict_sync(void);

static NSURLRequest *oneios_prepare_mzfinance_redirect_request(NSURLRequest *req)
{
    if (![req isKindOfClass:[NSURLRequest class]] ||
        ![req.URL.host hasSuffix:@"-buy.itunes.apple.com"] ||
        ![req.URL.path containsString:@"/WebObjects/MZFinance.woa/wa/authenticate"]) {
        return req;
    }
    NSMutableURLRequest *mut = [req mutableCopy];
    [mut setValue:@"iTunes/12.6.5 (Macintosh; OS X 10.13.6) AppleWebKit/605.1.15" forHTTPHeaderField:@"User-Agent"];
    static NSString *const kStripType1[] = {
        @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
        @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",
    };
    for (size_t i = 0; i < sizeof(kStripType1) / sizeof(kStripType1[0]); ++i)
        [mut setValue:nil forHTTPHeaderField:kStripType1[i]];
    if (oneios_amd_url()) {
        NSDictionary *amd = oneios_amd_fetch_dict_sync();
        id amdOtp = amd[@"X-Apple-AMD"];
        id amdMid = amd[@"X-Apple-AMD-M"];
        if ([amdOtp isKindOfClass:[NSString class]] && static_cast<NSString *>(amdOtp).length > 0 &&
            [amdMid isKindOfClass:[NSString class]] && static_cast<NSString *>(amdMid).length > 0) {
            [mut setValue:static_cast<NSString *>(amdOtp) forHTTPHeaderField:@"X-Apple-AMD"];
            [mut setValue:static_cast<NSString *>(amdMid) forHTTPHeaderField:@"X-Apple-AMD-M"];
        }
    }
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: preserved iTunes UA + Type 2 AMD on redirect -> %{public}@ (sig=%lu)",
           mut.URL.host ?: @"?",
           static_cast<unsigned long>([mut valueForHTTPHeaderField:@"X-Apple-ActionSignature"].length));
    return mut;
}

static void oneios_ams_will_perform_redirect(id self, SEL selector, id session, id task, id response,
                                             NSURLRequest *newRequest, void (^completionHandler)(NSURLRequest *))
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id, id, NSURLRequest *, void (^)(NSURLRequest *))>(
        oneios_original_ams_redirect);
    void (^wrappedCompletion)(NSURLRequest *) = ^(NSURLRequest *finalReq) {
        NSURLRequest *outReq = oneios_prepare_mzfinance_redirect_request(finalReq);
        if (completionHandler)
            completionHandler(outReq);
    };
    if (original)
        original(self, selector, session, task, response, newRequest, wrappedCompletion);
    else
        wrappedCompletion(newRequest);
}

static id oneios_ams_data_task(id self, SEL selector, id request)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_ams_data_task);
    id rewritten = oneios_maybe_rewrite_store_request(request);
    id task = original(self, selector, rewritten);
    oneios_store_attach_context(task, rewritten);
    return task;
}

/* --- Storefront suffix normalization (,32 -> ,29) --- */
static void oneios_ac_set_storefront(id self, SEL selector, id storefront)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id)>(oneios_original_ac_set_storefront);
    original(self, selector, oneios_store_normalized_storefront(storefront));
}

static void oneios_ac_set_storefront_media_type(id self, SEL selector, id storefront, id mediaType)
{
    auto original = reinterpret_cast<void (*)(id, SEL, id, id)>(oneios_original_ac_set_storefront_media_type);
    original(self, selector, oneios_store_normalized_storefront(storefront), mediaType);
}

static char oneios_mzauth_resp_logged_key;
static NSString *oneios_mzauth_last_pod = nil;

static NSString *oneios_mzauth_extract_pod_from_cookie(NSString *cookieHeader)
{
    if (![cookieHeader isKindOfClass:NSString.class] || cookieHeader.length == 0)
        return nil;
    NSRange r = [cookieHeader rangeOfString:@"itspod="];
    if (r.location == NSNotFound)
        return nil;
    NSUInteger pos = NSMaxRange(r);
    NSUInteger start = pos;
    while (pos < cookieHeader.length) {
        unichar c = [cookieHeader characterAtIndex:pos];
        if (c < '0' || c > '9')
            break;
        ++pos;
    }
    if (pos == start || pos - start > 4)
        return nil;
    return [cookieHeader substringWithRange:NSMakeRange(start, pos - start)];
}

static void oneios_log_mzauth_response_once(NSHTTPURLResponse *response, NSDictionary *headers)
{
    if (!response)
        return;
    NSString *host = response.URL.host;
    NSString *path = response.URL.path;
    if (!host)
        return;
    if (!([host isEqualToString:@"auth.itunes.apple.com"] ||
          ([host hasSuffix:@"-buy.itunes.apple.com"] &&
           [path containsString:@"/WebObjects/MZFinance.woa/wa/authenticate"]))) {
        return;
    }
    if (objc_getAssociatedObject(response, &oneios_mzauth_resp_logged_key))
        return;
    objc_setAssociatedObject(response, &oneios_mzauth_resp_logged_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSDictionary *d = [headers isKindOfClass:NSDictionary.class] ? headers : nil;
    NSString *ctype = d[@"Content-Type"] ?: d[@"content-type"] ?: @"(nil)";
    NSString *clen = d[@"Content-Length"] ?: d[@"content-length"] ?: @"(nil)";
    NSString *pod = d[@"pod"] ?: d[@"itspod"] ?: @"(nil)";
    NSString *gHdr = d[@"g"] ?: @"(nil)";
    NSString *amdAct = d[@"x-apple-amd-action"] ?: d[@"X-Apple-AMD-Action"] ?: @"(nil)";
    BOOL hasCookie = (d[@"Set-Cookie"] != nil || d[@"set-cookie"] != nil);
    if ([pod isKindOfClass:NSString.class] && pod.length > 0 && pod.length <= 4 &&
        [pod rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound) {
        os_unfair_lock_lock(&oneios_appleid_lock);
        oneios_mzauth_last_pod = [pod copy];
        os_unfair_lock_unlock(&oneios_appleid_lock);
    }
    NSString *locRaw = d[@"Location"] ?: d[@"location"];
    NSString *locSafe = @"(nil)";
    if ([locRaw isKindOfClass:NSString.class] && static_cast<NSString *>(locRaw).length > 0) {
        NSURL *lu = [NSURL URLWithString:static_cast<NSString *>(locRaw)];
        locSafe = lu.host ? [NSString stringWithFormat:@"%@%@", lu.host, lu.path ?: @"/"] : @"(present)";
    }
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: MZAuth resp host=%{public}@ path=%{public}@ http=%ld ctype=%{public}@ clen=%{public}@ "
           "pod=%{public}@ amd=%{public}@ ck=%d g=%{public}@ loc=%{public}@",
           host, path ?: @"/", (long)response.statusCode, ctype, clen, pod, amdAct, hasCookie ? 1 : 0, gHdr, locSafe);
}

static NSDictionary *oneios_strip_amd_action_headers(NSDictionary *headers)
{
    if (![headers isKindOfClass:NSDictionary.class])
        return headers;
    BOOL needsStrip = NO;
    for (NSString *key in headers) {
        if ([key isKindOfClass:NSString.class] &&
            (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "x-apple-amd-action") ||
             oneios_store_name_equals_case_insensitive_c(key.UTF8String, "x-apple-amd-data"))) {
            needsStrip = YES;
            break;
        }
    }
    if (!needsStrip)
        return headers;
    NSMutableDictionary *copy = [headers mutableCopy];
    for (NSString *key in [copy allKeys]) {
        if ([key isKindOfClass:NSString.class] &&
            (oneios_store_name_equals_case_insensitive_c(key.UTF8String, "x-apple-amd-action") ||
             oneios_store_name_equals_case_insensitive_c(key.UTF8String, "x-apple-amd-data"))) {
            [copy removeObjectForKey:key];
        }
    }
    return copy;
}

static BOOL oneios_is_mzfinance_auth_response(NSHTTPURLResponse *response)
{
    NSString *host = response.URL.host;
    NSString *path = response.URL.path;
    return host && [host hasSuffix:@"-buy.itunes.apple.com"] &&
           [path containsString:@"/WebObjects/MZFinance.woa/wa/authenticate"];
}

static id oneios_http_value_for_header_field(id self, SEL selector, id field)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_http_value_for_header_field);
    id value = original(self, selector, field);
    if ([self isKindOfClass:NSHTTPURLResponse.class]) {
        NSHTTPURLResponse *response = static_cast<NSHTTPURLResponse *>(self);
        auto origAll = reinterpret_cast<id (*)(id, SEL)>(oneios_original_http_all_header_fields);
        NSDictionary *allH = origAll ? origAll(self, @selector(allHeaderFields)) : nil;
        oneios_log_mzauth_response_once(response, allH);
        if ([field isKindOfClass:NSString.class]) {
            const char *f = static_cast<NSString *>(field).UTF8String;
            if (oneios_is_mzfinance_auth_response(response) &&
                (oneios_store_name_equals_case_insensitive_c(f, "x-apple-amd-action") ||
                 oneios_store_name_equals_case_insensitive_c(f, "x-apple-amd-data"))) {
                return nil;
            }
            if (oneios_store_header_is_store_front_c(f) &&
                oneios_store_host_is_itunes_c(response.URL.host.UTF8String)) {
                return oneios_store_normalized_storefront(value);
            }
        }
    }
    return value;
}

static id oneios_http_all_header_fields(id self, SEL selector)
{
    auto original = reinterpret_cast<id (*)(id, SEL)>(oneios_original_http_all_header_fields);
    id headers = original(self, selector);
    if (![headers isKindOfClass:NSDictionary.class] || ![self isKindOfClass:NSHTTPURLResponse.class])
        return headers;
    NSHTTPURLResponse *response = static_cast<NSHTTPURLResponse *>(self);
    oneios_log_mzauth_response_once(response, static_cast<NSDictionary *>(headers));
    if (oneios_is_mzfinance_auth_response(response))
        headers = oneios_strip_amd_action_headers(static_cast<NSDictionary *>(headers));
    if (!oneios_store_host_is_itunes_c(response.URL.host.UTF8String))
        return headers;
    NSDictionary *dictionary = static_cast<NSDictionary *>(headers);
    for (NSString *key in dictionary) {
        if ([key isKindOfClass:NSString.class] && oneios_store_header_is_store_front_c(key.UTF8String) &&
            [dictionary[key] isKindOfClass:NSString.class]) {
            return oneios_store_normalized_headers(dictionary);
        }
    }
    return headers;
}

/* --- APSR reverse-push disable (kills a 30 s IDS timeout on buyProduct) --- */
static double oneios_reverse_push_sampling_percentage(id self, SEL selector, id task)
{
    (void)self;
    (void)selector;
    (void)task;
    return 0.0;
}

/* On iOS 27 (24A446/24B156), +[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:]
 * has encoding @24@0:8@16 (returns an object wrapper — AMSBagValue or AMSPromise — instead of a
 * raw double). Dispatch on the original return object's runtime class so callers always receive
 * the exact wrapper type they expect with value 0.0. */
static id oneios_reverse_push_sampling_percentage_obj(id self, SEL selector, id task)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_reverse_push_sampling_percentage);
    id origObj = original ? original(self, selector, task) : nil;
    Class promiseCls = objc_getClass("AMSPromise");
    if (promiseCls && (!origObj || [origObj isKindOfClass:promiseCls])) {
        SEL promiseSel = sel_registerName("promiseWithResult:");
        Method m = class_getClassMethod(promiseCls, promiseSel);
        if (m) {
            auto fn = reinterpret_cast<id (*)(id, SEL, id)>(method_getImplementation(m));
            id zeroPromise = fn(promiseCls, promiseSel, @(0.0));
            if (zeroPromise)
                return zeroPromise;
        }
    }
    Class bagValCls = objc_getClass("AMSBagValue");
    if (bagValCls && origObj && [origObj isKindOfClass:bagValCls]) {
        SEL frozenSel = sel_registerName("frozenBagValueWithKey:value:valueType:");
        Method m = class_getClassMethod(bagValCls, frozenSel);
        if (m) {
            auto fn = reinterpret_cast<id (*)(id, SEL, id, id, NSUInteger)>(method_getImplementation(m));
            id zeroBag = fn(bagValCls, frozenSel, @"aps-sampling-percentage", @(0.0), kOneiOSAMSBagValueTypeDouble);
            if (zeroBag)
                return zeroBag;
        }
    }
    if ([origObj isKindOfClass:NSNumber.class])
        return @(0.0);
    return origObj;
}

static void oneios_set_reverse_push_type(id self, SEL selector, long long type)
{
    (void)type;
    auto original = reinterpret_cast<void (*)(id, SEL, long long)>(oneios_original_set_reverse_push_type);
    original(self, selector, 0);
}

static long long oneios_reverse_push_type(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return 0;
}

/* --- Store download path (AMSURLProtocolHandler), gated behind ONEIOS_STORE_DOWNLOAD=1 --- */
static int oneios_store_status_is_zero(NSDictionary *dictionary)
{
    id status = dictionary[@"status"];
    if (!status || status == [NSNull null])
        return 0;
    if ([status isKindOfClass:NSNumber.class])
        return [static_cast<NSNumber *>(status) integerValue] == 0;
    if ([status isKindOfClass:NSString.class])
        return [static_cast<NSString *>(status) isEqualToString:@"0"];
    return 0;
}

static id oneios_store_protocol_decode_common(id self, SEL selector, id mutableData, id taskObject,
                                              NSError *__autoreleasing *error, IMP origImp)
{
    auto original = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(origImp);
    id decoded = original(self, selector, mutableData, taskObject, error);

    NSURLSessionTask *task =
        [taskObject isKindOfClass:NSURLSessionTask.class] ? static_cast<NSURLSessionTask *>(taskObject) : nil;
    NSHTTPURLResponse *response = (task && [task.response isKindOfClass:NSHTTPURLResponse.class])
                                      ? static_cast<NSHTTPURLResponse *>(task.response)
                                      : nil;
    if (response &&
        ([response.URL.host isEqualToString:@"auth.itunes.apple.com"] ||
         ([response.URL.host hasSuffix:@"-buy.itunes.apple.com"] &&
          [response.URL.path containsString:@"/WebObjects/MZFinance.woa/wa/authenticate"]))) {
        NSUInteger rawLen = [mutableData isKindOfClass:NSData.class] ? static_cast<NSData *>(mutableData).length : 0;
        NSString *ctype = [response valueForHTTPHeaderField:@"Content-Type"] ?: @"(nil)";
        NSString *loc = [response valueForHTTPHeaderField:@"Location"] ?: @"(nil)";
        NSString *keys = @"(non-dict)";
        NSString *ft = @"(nil)";
        NSString *cm = @"(nil)";
        if ([decoded isKindOfClass:NSDictionary.class]) {
            NSDictionary *d = static_cast<NSDictionary *>(decoded);
            keys = [[d.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
            if (d[@"failureType"])
                ft = [d[@"failureType"] description];
            if ([d[@"customerMessage"] isKindOfClass:NSString.class])
                cm = static_cast<NSString *>(d[@"customerMessage"]);
        }
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: MZAuth decode path=%{public}@ http=%ld rawLen=%lu ctype=%{public}@ loc=%{public}@ "
               "ft=%{public}@ cm=%{public}@ keys=[%{public}@] err=%ld",
               response.URL.path ?: @"/", (long)response.statusCode, static_cast<unsigned long>(rawLen), ctype, loc, ft,
               cm, keys, (long)((error && *error) ? (*error).code : 0));
    }

    if (!decoded || (error && *error != nil) || !oneios_store_download_enabled() || !task)
        return decoded;
    if (!response || response.statusCode != 200 || ![decoded isKindOfClass:NSDictionary.class])
        return decoded;

    NSString *host = response.URL.host;
    NSString *path = response.URL.path;
    BOOL isBuyProduct = [path containsString:@"buyProduct"];
    BOOL isVolumeDownload = [path containsString:@"volumeStoreDownloadProduct"];
    if ((!isBuyProduct && !isVolumeDownload) || !oneios_store_host_is_itunes_c(host.UTF8String))
        return decoded;
    NSDictionary *dictionary = static_cast<NSDictionary *>(decoded);

    NSURLRequest *currentRequest = task.currentRequest ?: task.originalRequest;
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: decode path=%{public}@ status=%{public}@ failureType=%{public}@ songs=%lu", path ?: @"?",
           dictionary[@"status"] ?: @"nil", dictionary[@"failureType"] ?: @"nil",
           static_cast<unsigned long>([dictionary[@"songList"] isKindOfClass:NSArray.class]
                                          ? static_cast<NSArray *>(dictionary[@"songList"]).count
                                          : 0));

    NSDictionary *context = objc_getAssociatedObject(task, &oneios_store_context_key);
    if (!context && currentRequest) {
        NSDictionary *body = nil;
        if (currentRequest.HTTPBody.length > 0) {
            id parsed = [NSPropertyListSerialization propertyListWithData:currentRequest.HTTPBody
                                                                  options:0
                                                                   format:NULL
                                                                    error:nil];
            if ([parsed isKindOfClass:NSDictionary.class])
                body = static_cast<NSDictionary *>(parsed);
        }
        context = oneios_store_context_for_request(currentRequest, body, oneios_store_user_agent());
    }
    if (!context)
        return decoded;

    /* Overlay the freshest wire headers from the task's current request. */
    if (currentRequest.allHTTPHeaderFields.count > 0) {
        NSMutableDictionary *updated = [context mutableCopy];
        NSMutableDictionary *headers = [context[@"headers"] isKindOfClass:NSDictionary.class]
                                           ? [context[@"headers"] mutableCopy]
                                           : [NSMutableDictionary dictionary];
        [headers addEntriesFromDictionary:currentRequest.allHTTPHeaderFields];
        updated[@"headers"] = [headers copy];
        context = [updated copy];
    }

    /* Case A: STDQ free-app purchase succeeded (status=0, no dialog/failure, empty songList)
     * -> auto-issue volumeStoreDownloadProduct and return the populated songList. */
    if (isBuyProduct &&
        oneios_store_should_auto_download_stdq_c([context[@"isIAP"] boolValue] ? 1 : 0,
                                                 oneios_store_status_is_zero(dictionary),
                                                 dictionary[@"dialog"] != nil, dictionary[@"failureType"] != nil,
                                                 oneios_store_song_list_valid(dictionary),
                                                 [context[@"pricingParameters"] UTF8String])) {
        NSString *adamId = context[@"adamId"];
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: STDQ status=0 empty songList adamId=%{public}@ -> auto "
                               "volumeStoreDownloadProduct",
               adamId);
        NSDictionary *volumeDictionary = nil;
        NSData *volumeData = nil;
        const useconds_t autoDelays[3] = {0, 500000, 1000000};
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (autoDelays[attempt] > 0)
                usleep(autoDelays[attempt]);
            NSData *data = nil;
            NSDictionary *candidate = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &data);
            if (oneios_store_song_list_valid(candidate)) {
                volumeDictionary = candidate;
                volumeData = data;
                break;
            }
            id failureType = [candidate isKindOfClass:NSDictionary.class] ? candidate[@"failureType"] : nil;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: STDQ auto-download attempt %d adamId=%{public}@ no songList (failureType=%{public}@)",
                   attempt + 1, adamId, failureType ?: @"nil");
            if (failureType && ![[failureType description] isEqualToString:@"9610"])
                break;
        }
        if (volumeDictionary && volumeData) {
            NSDictionary *finalDictionary = volumeDictionary;
            NSDictionary *compatDictionary = nil;
            NSData *compatData = nil;
            if (oneios_store_resolve_compatible_download(context, volumeDictionary, volumeData, &compatDictionary,
                                                         &compatData))
                finalDictionary = compatDictionary;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: STDQ auto-download injected songList (count=%lu) adamId=%{public}@",
                   static_cast<unsigned long>([finalDictionary[@"songList"] isKindOfClass:NSArray.class]
                                                  ? static_cast<NSArray *>(finalDictionary[@"songList"]).count
                                                  : 0),
                   adamId);
            return finalDictionary;
        }
        return decoded;
    }

    /* Case B: volumeStoreDownloadProduct returned a songList -> ensure a guest-compatible
     * MinimumOSVersion build. */
    if (isVolumeDownload && oneios_store_song_list_valid(dictionary)) {
        NSData *originalData = [mutableData isKindOfClass:NSData.class] ? static_cast<NSData *>(mutableData) : nil;
        NSDictionary *compatDictionary = nil;
        NSData *compatData = nil;
        if (oneios_store_resolve_compatible_download(context, dictionary, originalData, &compatDictionary,
                                                     &compatData))
            return compatDictionary;
    }

    /* Case C: volumeStoreDownloadProduct transient failureType=5002 -> bounded retry with
     * short backoff and the full session headers. */
    if (isVolumeDownload && !oneios_store_song_list_valid(dictionary) && dictionary[@"failureType"] &&
        oneios_store_failure_type_is_transient_c([[dictionary[@"failureType"] description] UTF8String])) {
        NSString *adamId = context[@"adamId"] ?: @"?";
        const useconds_t retryDelays[3] = {500000, 1200000, 2000000};
        for (int attempt = 0; attempt < 3; ++attempt) {
            usleep(retryDelays[attempt]);
            NSData *retryData = nil;
            NSDictionary *retry = oneios_store_fetch_volume_download(context, context[@"appExtVrsId"], &retryData);
            id failureType = [retry isKindOfClass:NSDictionary.class] ? retry[@"failureType"] : nil;
            NSUInteger songCount = [retry[@"songList"] isKindOfClass:NSArray.class]
                                       ? static_cast<NSArray *>(retry[@"songList"]).count
                                       : 0;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: volumeStoreDownloadProduct 5002 retry %d/3 adamId=%{public}@ -> songs=%lu "
                   "failureType=%{public}@",
                   attempt + 1, adamId, static_cast<unsigned long>(songCount), failureType ?: @"nil");
            if (oneios_store_song_list_valid(retry)) {
                NSDictionary *finalDictionary = retry;
                NSDictionary *compatDictionary = nil;
                NSData *compatData = nil;
                if (oneios_store_resolve_compatible_download(context, retry, retryData, &compatDictionary,
                                                             &compatData))
                    finalDictionary = compatDictionary;
                return finalDictionary;
            }
            if (failureType &&
                !oneios_store_failure_type_is_transient_c([[failureType description] UTF8String]))
                break;
        }
    }

    return decoded;
}

static id oneios_plist_with_data_impl(id self, SEL _cmd, NSData *data, NSPropertyListReadOptions opt,
                                      NSPropertyListFormat *fmt, NSError *__autoreleasing *error)
{
    auto orig = reinterpret_cast<id (*)(id, SEL, NSData *, NSPropertyListReadOptions, NSPropertyListFormat *,
                                        NSError *__autoreleasing *)>(oneios_original_plist_with_data);
    id obj = orig ? orig(self, _cmd, data, opt, fmt, error) : nil;
    if ([obj isKindOfClass:[NSDictionary class]] && [data isKindOfClass:[NSData class]] &&
        data.length >= 80 && data.length <= 4096) {
        NSDictionary *d = static_cast<NSDictionary *>(obj);
        if (d[@"failureType"] || d[@"customerMessage"] || d[@"dsPersonId"] || d[@"accountInfo"] ||
            d[@"m-allowed"] || d[@"action"] || d[@"dialog"]) {
            NSString *keys = [[d.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
            NSString *ft = d[@"failureType"] ? [d[@"failureType"] description] : @"(nil)";
            NSString *cm = [d[@"customerMessage"] isKindOfClass:[NSString class]]
                               ? static_cast<NSString *>(d[@"customerMessage"])
                               : @"(nil)";
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: MZAuth plist len=%lu ft=%{public}@ cm=%{public}@ keys=[%{public}@]",
                   static_cast<unsigned long>(data.length), ft, cm, keys);
        }
    }
    return obj;
}

static id oneios_store_protocol_decode(id self, SEL selector, id mutableData, id taskObject,
                                       NSError *__autoreleasing *error)
{
    return oneios_store_protocol_decode_common(self, selector, mutableData, taskObject, error,
                                               oneios_original_store_protocol_decode);
}

static id oneios_store_protocol_decode_data(id self, SEL selector, id data, id taskObject,
                                            NSError *__autoreleasing *error)
{
    return oneios_store_protocol_decode_common(self, selector, data, taskObject, error,
                                               oneios_original_store_protocol_decode_data);
}

// One hook of an activator, tried whatever the others did. A selector whose ABI this build does not have must
// not keep the remaining hooks of the same activator from being installed: iOS 27.2.1 (24B156) changed three of
// them, and the old chain (the next hook only when the previous one succeeded) left the rest unhooked after the
// first refusal. The activator reports the first refusal; every hook that fits is installed.
static BOOL oneios_try_hook(BOOL *allOk, NSError **first, Class target, const char *selectorName,
                            const char *expectedRet, const char *const *expectedArgs, unsigned argCount,
                            IMP replacement, IMP *originalOut, BOOL *hookedFlag, NSString *label)
{
    NSError *one = nil;
    BOOL hooked = oneios_replace_method(target, selectorName, expectedRet, expectedArgs, argCount, replacement,
                                        originalOut, hookedFlag, label, &one);
    if (!hooked) {
        *allOk = NO;
        if (*first == nil)
            *first = one;
    }
    return hooked;
}

static id oneios_mescal_promise_for_data(NSData *data, const char *label)
{
    Class mutPromiseCls = objc_getClass("AMSMutablePromise");
    if (!mutPromiseCls || ![data isKindOfClass:NSData.class] || data.length == 0)
        return nil;
    id promise = [[mutPromiseCls alloc] init];
    if (!promise)
        return nil;
    NSUInteger inputLen = data.length;
    SEL finishResSel = sel_registerName("finishWithResult:");
    SEL finishErrSel = sel_registerName("finishWithError:");
    oneios_sapd_sign_async(data, 20.0, ^(NSData *signature, NSError *error) {
        if (signature.length > 0 && [promise respondsToSelector:finishResSel]) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}s %lu B -> sapd %lu B", label,
                   static_cast<unsigned long>(inputLen), static_cast<unsigned long>(signature.length));
            reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(promise, finishResSel, signature);
            return;
        }
        if ([promise respondsToSelector:finishErrSel]) {
            NSError *e = error ?: oneios_appleid_error(@"sapd unavailable");
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}s %lu B -> sapd failed (%{public}@)", label,
                         static_cast<unsigned long>(inputLen), e);
            reinterpret_cast<void (*)(id, SEL, id)>(objc_msgSend)(promise, finishErrSel, e);
        }
    });
    return promise;
}

static id oneios_mescal_sig_promise_impl(id self, SEL _cmd, id data, long long type, id bag)
{
    id promise = oneios_mescal_promise_for_data(data, "AMSMescal signaturePromiseFromData");
    if (promise)
        return promise;
    auto orig = reinterpret_cast<id (*)(id, SEL, id, long long, id)>(oneios_original_mescal_sig_promise);
    return orig ? orig(self, _cmd, data, type, bag) : nil;
}

static id oneios_mescal_sess_sign_impl(id self, SEL _cmd, id data, id bag)
{
    id promise = oneios_mescal_promise_for_data(data, "AMSMescalSession signData:bag:");
    if (promise)
        return promise;
    auto orig = reinterpret_cast<id (*)(id, SEL, id, id)>(oneios_original_mescal_sess_sign);
    return orig ? orig(self, _cmd, data, bag) : nil;
}

static id oneios_mescal_sess_sign_err_impl(id self, SEL _cmd, id data, id bag, NSError *__autoreleasing *error)
{
    if ([data isKindOfClass:NSData.class] && static_cast<NSData *>(data).length > 0) {
        NSError *sapdErr = nil;
        NSData *sig = oneios_sapd_sign_sync(data, &sapdErr);
        if (sig.length > 0) {
            os_log(OS_LOG_DEFAULT, "OneiOSAppleID: AMSMescalSession signData:bag:error: %lu B -> sapd %lu B",
                   static_cast<unsigned long>(static_cast<NSData *>(data).length),
                   static_cast<unsigned long>(sig.length));
            if (error)
                *error = nil;
            return sig;
        }
    }
    auto orig = reinterpret_cast<id (*)(id, SEL, id, id, NSError *__autoreleasing *)>(oneios_original_mescal_sess_sign_err);
    return orig ? orig(self, _cmd, data, bag, error) : nil;
}

static BOOL oneios_appleid_activate_mescal(Class amsMescal, Class amsMescalSession, NSError **error)
{
    if (!amsMescal && !amsMescalSession)
        return YES;
    static const char *const kSigPromiseArgs[] = {"@", ":", "@", "INT", "@"};
    static const char *const kSignBagArgs[] = {"@", ":", "@", "@"};
    static const char *const kSignBagErrArgs[] = {"@", ":", "@", "@", "^@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (amsMescal) {
        Class meta = object_getClass(amsMescal);
        oneios_try_hook(&ok, &first, meta, "signaturePromiseFromData:type:bag:", "@", kSigPromiseArgs,
                        sizeof(kSigPromiseArgs) / sizeof(kSigPromiseArgs[0]),
                        reinterpret_cast<IMP>(oneios_mescal_sig_promise_impl), &oneios_original_mescal_sig_promise,
                        &oneios_mescal_sig_promise_hooked, @"+[AMSMescal signaturePromiseFromData:type:bag:]");
    }
    if (amsMescalSession) {
        oneios_try_hook(&ok, &first, amsMescalSession, "signData:bag:", "@", kSignBagArgs,
                        sizeof(kSignBagArgs) / sizeof(kSignBagArgs[0]),
                        reinterpret_cast<IMP>(oneios_mescal_sess_sign_impl), &oneios_original_mescal_sess_sign,
                        &oneios_mescal_sess_sign_hooked, @"-[AMSMescalSession signData:bag:]");
        oneios_try_hook(&ok, &first, amsMescalSession, "signData:bag:error:", "@", kSignBagErrArgs,
                        sizeof(kSignBagErrArgs) / sizeof(kSignBagErrArgs[0]),
                        reinterpret_cast<IMP>(oneios_mescal_sess_sign_err_impl), &oneios_original_mescal_sess_sign_err,
                        &oneios_mescal_sess_sign_err_hooked, @"-[AMSMescalSession signData:bag:error:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_store_signing(Class ssvFairPlaySAPSession, NSError **error)
{
    if (!ssvFairPlaySAPSession)
        return YES;
    static const char *const kSignatureArgs[] = {"@", ":", "@", "^@"};
    static const char *const kCompletionArgs[] = {"@", ":", "@", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, ssvFairPlaySAPSession, "signatureWithData:error:", "@", kSignatureArgs,
                    sizeof(kSignatureArgs) / sizeof(kSignatureArgs[0]),
                    reinterpret_cast<IMP>(oneios_ssv_signature_with_data), &oneios_original_ssv_signature_with_data,
                    &oneios_ssv_signature_with_data_hooked, @"-[SSVFairPlaySAPSession signatureWithData:error:]");
    oneios_try_hook(&ok, &first, ssvFairPlaySAPSession, "signData:completionBlock:", "v", kCompletionArgs,
                    sizeof(kCompletionArgs) / sizeof(kCompletionArgs[0]),
                    reinterpret_cast<IMP>(oneios_ssv_sign_data_completion), &oneios_original_ssv_sign_data_completion,
                    &oneios_ssv_sign_data_completion_hooked, @"-[SSVFairPlaySAPSession signData:completionBlock:]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_store_user_agent(Class amsURLSession, NSError **error)
{
    if (!amsURLSession)
        return YES;
    static const char *const kDataTaskArgs[] = {"@", ":", "@"};
    static const char *const kDataTaskCompletionArgs[] = {"@", ":", "@", "@"};
    static const char *const kDataTaskSignpostArgs[] = {"@", ":", "@", "INT", "@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:signpostID:completionHandler:", "@",
                    kDataTaskSignpostArgs, sizeof(kDataTaskSignpostArgs) / sizeof(kDataTaskSignpostArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_signpost), &oneios_original_ams_data_task_signpost,
                    &oneios_ams_data_task_signpost_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:signpostID:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:completionHandler:", "@",
                    kDataTaskCompletionArgs, sizeof(kDataTaskCompletionArgs) / sizeof(kDataTaskCompletionArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_data_task_completion), &oneios_original_ams_data_task_completion,
                    &oneios_ams_data_task_completion_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:completionHandler:]");
    oneios_try_hook(&ok, &first, amsURLSession, "dataTaskWithRequest:", "@", kDataTaskArgs,
                    sizeof(kDataTaskArgs) / sizeof(kDataTaskArgs[0]), reinterpret_cast<IMP>(oneios_ams_data_task),
                    &oneios_original_ams_data_task, &oneios_ams_data_task_hooked,
                    @"-[AMSURLSession dataTaskWithRequest:]");
    static const char *const kRedirectArgs[] = {"@", ":", "@", "@", "@", "@", "@?"};
    oneios_try_hook(&ok, &first, amsURLSession,
                    "URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:", "v", kRedirectArgs,
                    sizeof(kRedirectArgs) / sizeof(kRedirectArgs[0]),
                    reinterpret_cast<IMP>(oneios_ams_will_perform_redirect), &oneios_original_ams_redirect,
                    &oneios_ams_redirect_hooked,
                    @"-[AMSURLSession URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:]");
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_storefront(Class account, Class httpURLResponse, NSError **error)
{
    if (!account && !httpURLResponse)
        return YES;
    static const char *const kSetterArgs[] = {"@", ":", "@"};
    static const char *const kSetterMediaArgs[] = {"@", ":", "@", "@"};
    static const char *const kGetterArgs[] = {"@", ":"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (account) {
        oneios_try_hook(&ok, &first, account, "ams_setStorefront:forMediaType:", "v", kSetterMediaArgs,
                        sizeof(kSetterMediaArgs) / sizeof(kSetterMediaArgs[0]),
                        reinterpret_cast<IMP>(oneios_ac_set_storefront_media_type),
                        &oneios_original_ac_set_storefront_media_type,
                        &oneios_ac_set_storefront_media_type_hooked,
                        @"-[ACAccount ams_setStorefront:forMediaType:]");
        oneios_try_hook(&ok, &first, account, "ams_setStorefront:", "v", kSetterArgs,
                        sizeof(kSetterArgs) / sizeof(kSetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_ac_set_storefront),
                        &oneios_original_ac_set_storefront, &oneios_ac_set_storefront_hooked,
                        @"-[ACAccount ams_setStorefront:]");
    }
    if (httpURLResponse) {
        oneios_try_hook(&ok, &first, httpURLResponse, "valueForHTTPHeaderField:", "@", kSetterArgs,
                        sizeof(kSetterArgs) / sizeof(kSetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_http_value_for_header_field),
                        &oneios_original_http_value_for_header_field,
                        &oneios_http_value_for_header_field_hooked,
                        @"-[NSHTTPURLResponse valueForHTTPHeaderField:]");
        oneios_try_hook(&ok, &first, httpURLResponse, "allHeaderFields", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_http_all_header_fields),
                        &oneios_original_http_all_header_fields,
                        &oneios_http_all_header_fields_hooked,
                        @"-[NSHTTPURLResponse allHeaderFields]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_reverse_push(Class purchaseProtocolHandler, Class urlRequestProperties, NSError **error)
{
    if (!purchaseProtocolHandler && !urlRequestProperties)
        return YES;
    static const char *const kGetterArgs[] = {"@", ":"};
    /* +[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:] is a class method with the task
     * argument: (Class self, SEL _cmd, id task). The 2-argument getter table made it "Unexpected ABI" on
     * iOS 27.2.1 (24B156), where the method really carries three arguments. */
    static const char *const kTaskArgs[] = {"@", ":", "@"};
    static const char *const kSetterTypeArgs[] = {"@", ":", "INT"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    if (purchaseProtocolHandler) {
        Class meta = object_getClass(purchaseProtocolHandler);
        Method samplingMethod = class_getInstanceMethod(meta, sel_registerName("reversePushSamplingPercentageForTask:"));
        char *retType = samplingMethod ? method_copyReturnType(samplingMethod) : NULL;
        BOOL objectReturn = (retType != NULL && oneios_type_matches_c("@", retType)) ? YES : NO;
        free(retType);
        oneios_try_hook(&ok, &first, meta, "reversePushSamplingPercentageForTask:", objectReturn ? "@" : "d", kTaskArgs,
                        sizeof(kTaskArgs) / sizeof(kTaskArgs[0]),
                        objectReturn ? reinterpret_cast<IMP>(oneios_reverse_push_sampling_percentage_obj)
                                     : reinterpret_cast<IMP>(oneios_reverse_push_sampling_percentage),
                        &oneios_original_reverse_push_sampling_percentage,
                        &oneios_reverse_push_sampling_percentage_hooked,
                        @"+[AMSPurchaseProtocolHandler reversePushSamplingPercentageForTask:]");
    }
    if (urlRequestProperties) {
        oneios_try_hook(&ok, &first, urlRequestProperties, "setReversePushType:", "v", kSetterTypeArgs,
                        sizeof(kSetterTypeArgs) / sizeof(kSetterTypeArgs[0]),
                        reinterpret_cast<IMP>(oneios_set_reverse_push_type),
                        &oneios_original_set_reverse_push_type, &oneios_set_reverse_push_type_hooked,
                        @"-[AMSURLRequestProperties setReversePushType:]");
        oneios_try_hook(&ok, &first, urlRequestProperties, "reversePushType", "q", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_reverse_push_type), &oneios_original_reverse_push_type,
                        &oneios_reverse_push_type_hooked, @"-[AMSURLRequestProperties reversePushType]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

BOOL oneios_appleid_activate_store_download(Class amsURLProtocolHandler, NSError **error)
{
    /* Hook decodeMutableData:task:error: for read-only MZAuth diagnostics; actual buyProduct
     * download rewriting inside oneios_store_protocol_decode remains gated on ONEIOS_STORE_DOWNLOAD=1. */
    if (!amsURLProtocolHandler)
        return YES;
    static const char *const kDecodeArgs[] = {"@", ":", "@", "@", "^@"};
    os_unfair_lock_lock(&oneios_appleid_lock);
    BOOL ok = YES;
    NSError *first = nil;
    oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeMutableData:task:error:", "@", kDecodeArgs,
                    sizeof(kDecodeArgs) / sizeof(kDecodeArgs[0]),
                    reinterpret_cast<IMP>(oneios_store_protocol_decode),
                    &oneios_original_store_protocol_decode, &oneios_store_protocol_decode_hooked,
                    @"-[AMSURLProtocolHandler decodeMutableData:task:error:]");
    oneios_try_hook(&ok, &first, amsURLProtocolHandler, "decodeData:task:error:", "@", kDecodeArgs,
                    sizeof(kDecodeArgs) / sizeof(kDecodeArgs[0]),
                    reinterpret_cast<IMP>(oneios_store_protocol_decode_data),
                    &oneios_original_store_protocol_decode_data, &oneios_store_protocol_decode_data_hooked,
                    @"-[AMSURLProtocolHandler decodeData:task:error:]");
    const char *proc = getprogname();
    if (proc && strcmp(proc, "accountsd") == 0) {
        Class plistMeta = object_getClass(NSPropertyListSerialization.class);
        static const char *const kPlistArgs[] = {"@", ":", "@", "INT", "^Q", "^@"};
        oneios_try_hook(&ok, &first, plistMeta, "propertyListWithData:options:format:error:", "@", kPlistArgs,
                        sizeof(kPlistArgs) / sizeof(kPlistArgs[0]),
                        reinterpret_cast<IMP>(oneios_plist_with_data_impl),
                        &oneios_original_plist_with_data, &oneios_plist_with_data_hooked,
                        @"+[NSPropertyListSerialization propertyListWithData:options:format:error:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

/* --- External Anisette v3 provider hook (akd / AKNativeAnisetteService) ---
 * When local CoreADI fails ADIProvisioningEnd (-43004) on a non-Apple-Silicon host, akd can
 * obtain real Apple-signed Anisette headers (X-Apple-I-MD, X-Apple-I-MD-M, X-Apple-I-MD-RINFO)
 * from a loopback Anisette v3 provider (default http://127.0.0.1:6969, override ONEIOS_ANISETTE_URL,
 * disable with ONEIOS_ANISETTE_URL=0). If no server is reachable, every method falls back cleanly
 * to the original AKNativeAnisetteService implementation. Tokens are never logged. */

static NSURL *oneios_anisette_url(void)
{
    static NSURL *url;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *env = getenv("ONEIOS_ANISETTE_URL");
        const char *raw = NULL;
        char fileBuf[256];
        if (env && env[0] != '\0') {
            raw = oneios_appleid_anisette_url_c(env);
        } else {
            FILE *fp = fopen("/private/var/oneios/anisette.url", "r");
            if (fp) {
                if (fgets(fileBuf, sizeof(fileBuf), fp)) {
                    size_t n = strlen(fileBuf);
                    while (n > 0 && (fileBuf[n - 1] == '\n' || fileBuf[n - 1] == '\r' || fileBuf[n - 1] == ' '))
                        fileBuf[--n] = '\0';
                    raw = oneios_appleid_anisette_url_c(fileBuf);
                }
                fclose(fp);
            }
            if (!raw && !fp) {
                raw = oneios_appleid_anisette_url_c(NULL);
            }
        }
        if (raw) {
            url = [NSURL URLWithString:[NSString stringWithUTF8String:raw]];
        }
    });
    return url;
}

static NSURLSession *oneios_anisette_session(void)
{
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.connectionProxyDictionary = @{};
        cfg.URLCache = nil;
        cfg.HTTPCookieStorage = nil;
        cfg.timeoutIntervalForRequest = 5.0;
        cfg.timeoutIntervalForResource = 5.0;
        session = [NSURLSession sessionWithConfiguration:cfg];
    });
    return session;
}

static id oneios_anisette_data_from_json(NSDictionary *dict)
{
    if (![dict isKindOfClass:[NSDictionary class]] || !oneios_anisette_data_class)
        return nil;
    NSString *mid = dict[@"X-Apple-I-MD-M"];
    NSString *otp = dict[@"X-Apple-I-MD"];
    if (![mid isKindOfClass:[NSString class]] || mid.length == 0 ||
        ![otp isKindOfClass:[NSString class]] || otp.length == 0)
        return nil;

    NSString *devId = dict[@"X-Mme-Device-Id"];
    if (![devId isKindOfClass:[NSString class]] || devId.length == 0)
        devId = dict[@"X-MMe-Device-Id"];
    NSString *lu = dict[@"X-Apple-I-MD-LU"];
    os_unfair_lock_lock(&oneios_appleid_lock);
    if ([devId isKindOfClass:[NSString class]] && devId.length > 0)
        oneios_anisette_cached_device_id = [devId copy];
    if ([lu isKindOfClass:[NSString class]] && lu.length > 0)
        oneios_anisette_cached_local_uuid = [lu copy];
    os_unfair_lock_unlock(&oneios_appleid_lock);

    id data = [[oneios_anisette_data_class alloc] init];
    if (!data)
        return nil;

    SEL setMidSel = sel_registerName("setMachineID:");
    SEL setOtpSel = sel_registerName("setOneTimePassword:");
    SEL setRinfoSel = sel_registerName("setRoutingInfo:");
    if (![data respondsToSelector:setMidSel] || ![data respondsToSelector:setOtpSel])
        return nil;

    reinterpret_cast<void (*)(id, SEL, NSString *)>(objc_msgSend)(data, setMidSel, mid);
    reinterpret_cast<void (*)(id, SEL, NSString *)>(objc_msgSend)(data, setOtpSel, otp);

    if ([data respondsToSelector:setRinfoSel]) {
        unsigned long long rinfo = 17106176ULL;
        id rawRinfo = dict[@"X-Apple-I-MD-RINFO"];
        if ([rawRinfo isKindOfClass:[NSString class]]) {
            const char *s = [static_cast<NSString *>(rawRinfo) UTF8String];
            if (s && s[0] != '\0')
                rinfo = strtoull(s, NULL, 10);
        } else if ([rawRinfo isKindOfClass:[NSNumber class]]) {
            rinfo = [static_cast<NSNumber *>(rawRinfo) unsignedLongLongValue];
        }
        reinterpret_cast<void (*)(id, SEL, unsigned long long)>(objc_msgSend)(data, setRinfoSel, rinfo);
    }
    return data;
}

static void oneios_anisette_fetch_async(void (^onResult)(id anisetteData))
{
    NSURL *url = oneios_anisette_url();
    if (!url) {
        onResult(nil);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:5.0];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    NSURLSessionDataTask *task = [oneios_anisette_session()
        dataTaskWithRequest:req
          completionHandler:^(NSData *body, NSURLResponse *response, NSError *netErr) {
              NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                     ? static_cast<NSHTTPURLResponse *>(response).statusCode
                                     : 0;
              if (netErr || !body || status != 200) {
                  if (!oneios_anisette_logged_fail) {
                      oneios_anisette_logged_fail = YES;
                      os_log_error(OS_LOG_DEFAULT,
                                   "OneiOSAppleID: external Anisette fetch failed (status=%ld err=%ld); falling back to native",
                                   (long)status, (long)(netErr ? netErr.code : 0));
                  }
                  onResult(nil);
                  return;
              }
              id parsed = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
              id anisette = oneios_anisette_data_from_json(parsed);
              if (anisette && !oneios_anisette_logged_active) {
                  oneios_anisette_logged_active = YES;
                  os_log(OS_LOG_DEFAULT,
                         "OneiOSAppleID: external Anisette provider active (host=%{public}@)",
                         url.host ?: @"?");
              }
              onResult(anisette);
          }];
    [task resume];
}

static id oneios_anisette_fetch_sync(void)
{
    if (!oneios_anisette_url())
        return nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    __block id result = nil;
    oneios_anisette_fetch_async(^(id data) {
        pthread_mutex_lock(&wait->mutex);
        result = data;
        wait->done = 1;
        pthread_cond_signal(&wait->condition);
        pthread_mutex_unlock(&wait->mutex);
        oneios_wait_release(wait);
    });
    struct timespec deadline = oneios_wait_deadline(6.0);
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
            break;
    }
    id out = wait->done ? result : nil;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
    return out;
}

static id oneios_anisette_tq_last_impl(id self, SEL _cmd, NSError **errorOut)
{
    id data = oneios_anisette_fetch_sync();
    if (data) {
        if (errorOut)
            *errorOut = nil;
        return data;
    }
    auto orig = reinterpret_cast<id (*)(id, SEL, NSError **)>(oneios_original_anisette_tq_last);
    return orig ? orig(self, _cmd, errorOut) : nil;
}

static id oneios_anisette_tq_dsid_impl(id self, SEL _cmd, unsigned long long dsid, NSError **errorOut)
{
    id data = oneios_anisette_fetch_sync();
    if (data) {
        if (errorOut)
            *errorOut = nil;
        return data;
    }
    auto orig = reinterpret_cast<id (*)(id, SEL, unsigned long long, NSError **)>(oneios_original_anisette_tq_dsid);
    return orig ? orig(self, _cmd, dsid, errorOut) : nil;
}

static NSString *oneios_anisette_cached_field(int which)
{
    auto readField = ^NSString *(void) {
        return which == 1 ? oneios_anisette_cached_local_uuid : oneios_anisette_cached_device_id;
    };
    os_unfair_lock_lock(&oneios_appleid_lock);
    NSString *val = readField();
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (val.length > 0)
        return val;
    (void)oneios_anisette_fetch_sync();
    os_unfair_lock_lock(&oneios_appleid_lock);
    val = readField();
    os_unfair_lock_unlock(&oneios_appleid_lock);
    return val.length > 0 ? val : nil;
}

static id oneios_akdevice_udid_impl(id self, SEL _cmd)
{
    NSString *devId = oneios_anisette_cached_field(0);
    if (devId)
        return devId;
    auto orig = reinterpret_cast<id (*)(id, SEL)>(oneios_original_akdevice_udid);
    return orig ? orig(self, _cmd) : nil;
}

static id oneios_akdevice_prov_id_impl(id self, SEL _cmd)
{
    NSString *devId = oneios_anisette_cached_field(0);
    if (devId)
        return devId;
    auto orig = reinterpret_cast<id (*)(id, SEL)>(oneios_original_akdevice_prov_id);
    return orig ? orig(self, _cmd) : nil;
}

static void oneios_req_add_lu_hash_impl(id self, SEL _cmd)
{
    NSString *lu = oneios_anisette_cached_field(1);
    if (lu && [self isKindOfClass:[NSMutableURLRequest class]]) {
        [static_cast<NSMutableURLRequest *>(self) setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
        return;
    }
    auto orig = reinterpret_cast<void (*)(id, SEL)>(oneios_original_req_add_lu_hash);
    if (orig)
        orig(self, _cmd);
}

static NSDictionary *oneios_anisette_fetch_dict_sync(void)
{
    NSURL *url = oneios_anisette_url();
    if (!url)
        return nil;
    oneios_wait_t *wait = oneios_wait_create();
    if (!wait)
        return nil;
    __block NSDictionary *result = nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:5.0];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    NSURLSessionDataTask *task = [oneios_anisette_session()
        dataTaskWithRequest:req
          completionHandler:^(NSData *body, NSURLResponse *response, NSError *netErr) {
              NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                     ? static_cast<NSHTTPURLResponse *>(response).statusCode
                                     : 0;
              NSDictionary *dict = nil;
              if (!netErr && body && status == 200) {
                  id parsed = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
                  if ([parsed isKindOfClass:[NSDictionary class]])
                      dict = static_cast<NSDictionary *>(parsed);
              }
              pthread_mutex_lock(&wait->mutex);
              result = dict;
              wait->done = 1;
              pthread_cond_signal(&wait->condition);
              pthread_mutex_unlock(&wait->mutex);
              oneios_wait_release(wait);
          }];
    [task resume];
    struct timespec deadline = oneios_wait_deadline(6.0);
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        if (pthread_cond_timedwait(&wait->condition, &wait->mutex, &deadline) != 0)
            break;
    }
    NSDictionary *out = wait->done ? result : nil;
    pthread_mutex_unlock(&wait->mutex);
    oneios_wait_release(wait);
    return out;
}

static NSURL *oneios_amd_url(void)
{
    static dispatch_once_t once;
    static NSURL *cached = nil;
    dispatch_once(&once, ^{
        NSString *raw = nil;
        const char *env = getenv("ONEIOS_AMD_URL");
        if (env && env[0] != '\0')
            raw = [NSString stringWithUTF8String:env];
        if (raw.length == 0)
            raw = [NSString stringWithContentsOfFile:@"/private/var/oneios/amd.url"
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
        raw = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (raw.length > 0)
            cached = [NSURL URLWithString:raw];
    });
    return cached;
}

static NSDictionary *oneios_amd_fetch_dict_sync(void)
{
    NSURL *url = oneios_amd_url();
    if (!url)
        return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.timeoutInterval = 8.0;
    NSHTTPURLResponse *resp = nil;
    NSData *data = oneios_store_http_sync(req, 10.0, &resp, NULL);
    if (!resp || resp.statusCode != 200 || data.length == 0)
        return nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? static_cast<NSDictionary *>(parsed) : nil;
}

static NSURLRequest *oneios_anisette_rewrite_auth_request(NSURLRequest *request)
{
    if (!request)
        return request;
    NSString *host = request.URL.host;
    NSString *path = request.URL.path;
    if (!host)
        return request;

    /* Store MZAuth (/auth/v1/native* on auth.itunes.apple.com) in accountsd / AppStore:
     * Apple's /auth/v1/native rejects sapd's CoreFP SAP v200 /legacy signature with an empty
     * HTTP 200 (g: t, content-length: 0) under iOS 27 UA, and returns 404/301 under iTunes/12.6.5.
     * Route to p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate?guid=<guid>
     * with iTunes/12.6.5 UA and the sapd X-Apple-ActionSignature (verified HTTP 200 text/xml).
     * Logs ONLY non-secret metadata (header names, plist key names, content-type, lengths). */
    BOOL isNativeMzAuth = [host isEqualToString:@"auth.itunes.apple.com"] && [path hasPrefix:@"/auth/v1/native"];
    BOOL isPodMzFinanceAuth =
        [host hasSuffix:@"-buy.itunes.apple.com"] && [path containsString:@"/WebObjects/MZFinance.woa/wa/authenticate"];
    if (isNativeMzAuth || isPodMzFinanceAuth) {
        NSMutableURLRequest *mut = [request mutableCopy];
        BOOL signedSapd = NO;
        BOOL addedAni = NO;
        BOOL hadMD = [mut valueForHTTPHeaderField:@"X-Apple-I-MD"].length > 0;
        NSUInteger sigBefore = [mut valueForHTTPHeaderField:@"X-Apple-ActionSignature"].length;
        if (sigBefore == 0 && mut.HTTPBody.length > 0) {
            NSError *sapdErr = nil;
            NSData *sig = oneios_sapd_sign_sync(mut.HTTPBody, &sapdErr);
            if (sig.length > 0) {
                [mut setValue:[sig base64EncodedStringWithOptions:0] forHTTPHeaderField:@"X-Apple-ActionSignature"];
                signedSapd = YES;
            }
        }
        if (oneios_anisette_url()) {
            NSDictionary *ani = oneios_anisette_fetch_dict_sync();
            if (ani) {
                static NSString *const kMzAniHeaders[] = {
                    @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
                    @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
                    @"X-Apple-I-TimeZone", @"X-Apple-Locale",
                };
                for (size_t i = 0; i < sizeof(kMzAniHeaders) / sizeof(kMzAniHeaders[0]); ++i) {
                    NSString *key = kMzAniHeaders[i];
                    id val = ani[key];
                    if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0)
                        [mut setValue:static_cast<NSString *>(val) forHTTPHeaderField:key];
                }
                addedAni = YES;
            }
        }
        NSData *body = mut.HTTPBody;
        NSString *magic = @"(empty)";
        NSString *bodyKeys = @"(unparsed)";
        NSString *bodyGuid = nil;
        if (body.length >= 2) {
            const uint8_t *b = static_cast<const uint8_t *>(body.bytes);
            magic = [NSString stringWithFormat:@"%02x%02x", b[0], b[1]];
            id parsed = [NSPropertyListSerialization propertyListWithData:body options:0 format:NULL error:nil];
            if (!parsed)
                parsed = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                NSDictionary *d = static_cast<NSDictionary *>(parsed);
                bodyKeys = [[d.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
                if ([d[@"guid"] isKindOfClass:[NSString class]] && static_cast<NSString *>(d[@"guid"]).length > 0)
                    bodyGuid = static_cast<NSString *>(d[@"guid"]);
            }
        }
        BOOL addedAmd = NO;
        if (oneios_amd_url()) {
            NSDictionary *amd = oneios_amd_fetch_dict_sync();
            id amdOtp = amd[@"X-Apple-AMD"];
            id amdMid = amd[@"X-Apple-AMD-M"];
            if ([amdOtp isKindOfClass:[NSString class]] && static_cast<NSString *>(amdOtp).length > 0 &&
                [amdMid isKindOfClass:[NSString class]] && static_cast<NSString *>(amdMid).length > 0) {
                [mut setValue:static_cast<NSString *>(amdOtp) forHTTPHeaderField:@"X-Apple-AMD"];
                [mut setValue:static_cast<NSString *>(amdMid) forHTTPHeaderField:@"X-Apple-AMD-M"];
                addedAmd = YES;
            }
        }
        if ((isNativeMzAuth || isPodMzFinanceAuth) && addedAmd) {
            /* Strip Type 1 GSA X-Apple-I-MD* headers so MZFinance sees clean Type 2 AMD + PET + sapd. */
            static NSString *const kStripType1[] = {
                @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
                @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",
            };
            for (size_t i = 0; i < sizeof(kStripType1) / sizeof(kStripType1[0]); ++i)
                [mut setValue:nil forHTTPHeaderField:kStripType1[i]];
            if (isNativeMzAuth) {
                NSString *targetUrlStr =
                    bodyGuid ? [NSString stringWithFormat:
                                             @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate?guid=%@",
                                             bodyGuid]
                             : @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate";
                NSURL *targetUrl = [NSURL URLWithString:targetUrlStr];
                if (targetUrl)
                    mut.URL = targetUrl;
            }
            [mut setValue:@"iTunes/12.6.5 (Macintosh; OS X 10.13.6) AppleWebKit/605.1.15" forHTTPHeaderField:@"User-Agent"];
        }
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: aligned MZAuth %{public}@ %{public}@ -> %{public}@ (sapd=%d ani=%d amd=%d hadMD=%d "
               "sig=%lu->%lu body=%lu magic=%{public}@ ctype=%{public}@ hasGuid=%d)",
               mut.HTTPMethod ?: @"(nil)", path ?: @"/", mut.URL.host ?: @"?", signedSapd ? 1 : 0, addedAni ? 1 : 0,
               addedAmd ? 1 : 0, hadMD ? 1 : 0,
               static_cast<unsigned long>(sigBefore),
               static_cast<unsigned long>([mut valueForHTTPHeaderField:@"X-Apple-ActionSignature"].length),
               static_cast<unsigned long>(body.length), magic,
               [mut valueForHTTPHeaderField:@"Content-Type"] ?: @"(nil)", bodyGuid ? 1 : 0);
        os_log(OS_LOG_DEFAULT, "OneiOSAppleID: MZAuth bodyKeys=[%{public}@]", bodyKeys);
        return mut;
    }

    if (!oneios_anisette_url())
        return request;
    if (!oneios_anisette_host_matches_c(host.UTF8String))
        return request;
    NSDictionary *ani = oneios_anisette_fetch_dict_sync();
    if (!ani)
        return request;

    NSMutableURLRequest *mut = [request mutableCopy];
    id provCiObj = ani[@"X-MMe-Client-Info"];
    const char *provCi =
        [provCiObj isKindOfClass:[NSString class]] ? static_cast<NSString *>(provCiObj).UTF8String : NULL;
    BOOL alignClientInfo =
        oneios_anisette_should_align_client_info_c(host.UTF8String, request.URL.path.UTF8String, provCi) != 0;
    static NSString *const kSyncHeaders[] = {
        @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
        @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
        @"X-Apple-I-TimeZone", @"X-Apple-Locale",
    };
    for (size_t i = 0; i < sizeof(kSyncHeaders) / sizeof(kSyncHeaders[0]); ++i) {
        NSString *key = kSyncHeaders[i];
        id val = ani[key];
        if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0) {
            [mut setValue:static_cast<NSString *>(val) forHTTPHeaderField:key];
        }
    }
    if (alignClientInfo) {
        static NSString *const kClientInfoHeaders[] = {
            @"X-MMe-Client-Info",
            @"User-Agent",
        };
        for (size_t i = 0; i < sizeof(kClientInfoHeaders) / sizeof(kClientInfoHeaders[0]); ++i) {
            NSString *key = kClientInfoHeaders[i];
            id val = ani[key];
            if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0) {
                [mut setValue:static_cast<NSString *>(val) forHTTPHeaderField:key];
            }
        }
    }

    BOOL rewroteCpd = NO;
    NSData *body = mut.HTTPBody;
    if (body.length > 0) {
        NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
        id plist = [NSPropertyListSerialization propertyListWithData:body
                                                             options:NSPropertyListMutableContainersAndLeaves
                                                              format:&fmt
                                                               error:nil];
        if ([plist isKindOfClass:[NSMutableDictionary class]]) {
            NSMutableDictionary *root = static_cast<NSMutableDictionary *>(plist);
            id reqObj = root[@"Request"];
            if ([reqObj isKindOfClass:[NSMutableDictionary class]]) {
                NSMutableDictionary *reqDict = static_cast<NSMutableDictionary *>(reqObj);
                id cpdObj = reqDict[@"cpd"];
                if ([cpdObj isKindOfClass:[NSMutableDictionary class]]) {
                    NSMutableDictionary *cpd = static_cast<NSMutableDictionary *>(cpdObj);
                    for (size_t i = 0; i < sizeof(kSyncHeaders) / sizeof(kSyncHeaders[0]); ++i) {
                        NSString *key = kSyncHeaders[i];
                        id val = ani[key];
                        if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0) {
                            cpd[key] = val;
                        }
                    }
                    if (alignClientInfo) {
                        id ci = ani[@"X-MMe-Client-Info"];
                        if ([ci isKindOfClass:[NSString class]] && static_cast<NSString *>(ci).length > 0) {
                            cpd[@"X-MMe-Client-Info"] = ci;
                        }
                    }
                    NSData *newBody = [NSPropertyListSerialization dataWithPropertyList:root
                                                                                 format:fmt
                                                                                options:0
                                                                                  error:nil];
                    if (newBody.length > 0) {
                        mut.HTTPBody = newBody;
                        [mut setValue:[NSString stringWithFormat:@"%lu", (unsigned long)newBody.length]
                            forHTTPHeaderField:@"Content-Length"];
                        rewroteCpd = YES;
                    }
                }
            }
        }
    }
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: aligned auth request for %{public}@ path=%{public}@ (cpd=%d clientInfo=%d)",
           host, request.URL.path ?: @"/", rewroteCpd ? 1 : 0, alignClientInfo ? 1 : 0);
    return mut;
}

static id oneios_nsurl_data_task_impl(id self, SEL _cmd, NSURLRequest *request)
{
    NSURLRequest *aligned = oneios_anisette_rewrite_auth_request(request);
    auto orig = reinterpret_cast<id (*)(id, SEL, NSURLRequest *)>(oneios_original_nsurl_data_task);
    return orig ? orig(self, _cmd, aligned) : nil;
}

static id oneios_nsurl_data_task_completion_impl(id self, SEL _cmd, NSURLRequest *request, id completion)
{
    NSURLRequest *aligned = oneios_anisette_rewrite_auth_request(request);
    auto orig = reinterpret_cast<id (*)(id, SEL, NSURLRequest *, id)>(oneios_original_nsurl_data_task_completion);
    return orig ? orig(self, _cmd, aligned, completion) : nil;
}

static NSDictionary *oneios_anisette_align_headers_dict(NSDictionary *headers, NSURL *url)
{
    if (!url || !oneios_anisette_url())
        return headers;
    NSString *host = url.host;
    if (!host || !oneios_anisette_host_matches_c(host.UTF8String))
        return headers;
    NSDictionary *ani = oneios_anisette_fetch_dict_sync();
    if (!ani)
        return headers;

    NSMutableDictionary *mut =
        [headers isKindOfClass:[NSDictionary class]] ? [headers mutableCopy] : [NSMutableDictionary dictionary];
    id provCiObj = ani[@"X-MMe-Client-Info"];
    const char *provCi =
        [provCiObj isKindOfClass:[NSString class]] ? static_cast<NSString *>(provCiObj).UTF8String : NULL;
    BOOL alignClientInfo =
        oneios_anisette_should_align_client_info_c(host.UTF8String, url.path.UTF8String, provCi) != 0;
    static NSString *const kSyncHeaders[] = {
        @"X-Apple-I-MD",      @"X-Apple-I-MD-M",     @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
        @"X-Mme-Device-Id",   @"X-Apple-I-SRL-NO",   @"X-Apple-I-Client-Time",
        @"X-Apple-I-TimeZone", @"X-Apple-Locale",
    };
    for (size_t i = 0; i < sizeof(kSyncHeaders) / sizeof(kSyncHeaders[0]); ++i) {
        NSString *key = kSyncHeaders[i];
        id val = ani[key];
        if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0)
            mut[key] = val;
    }
    if (alignClientInfo) {
        static NSString *const kClientInfoHeaders[] = {
            @"X-MMe-Client-Info",
            @"User-Agent",
        };
        for (size_t i = 0; i < sizeof(kClientInfoHeaders) / sizeof(kClientInfoHeaders[0]); ++i) {
            NSString *key = kClientInfoHeaders[i];
            id val = ani[key];
            if ([val isKindOfClass:[NSString class]] && static_cast<NSString *>(val).length > 0)
                mut[key] = val;
        }
    }
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: aligned AKAppleIDSession headers for %{public}@ path=%{public}@ (clientInfo=%d)",
           host, url.path ?: @"/", alignClientInfo ? 1 : 0);
    return [mut copy];
}

static void oneios_ak_session_req_or_hdrs_impl(id self, SEL _cmd, id session, id taskObj, id response,
                                               id completionObj)
{
    auto orig = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_original_ak_session_req_or_hdrs);
    if (!orig)
        return;
    auto completion = static_cast<void (^)(BOOL, NSDictionary *, NSURLRequest *)>(completionObj);
    NSURLSessionTask *task =
        [taskObj isKindOfClass:[NSURLSessionTask class]] ? static_cast<NSURLSessionTask *>(taskObj) : nil;
    NSURL *url = task.currentRequest.URL ?: task.originalRequest.URL;
    if (!completion || !url || !oneios_anisette_host_matches_c(url.host.UTF8String)) {
        orig(self, _cmd, session, taskObj, response, completionObj);
        return;
    }
    void (^wrapped)(BOOL, NSDictionary *, NSURLRequest *) =
        ^(BOOL cont, NSDictionary *headers, NSURLRequest *req) {
            NSURL *targetUrl = req.URL ?: url;
            NSDictionary *alignedHdrs = headers ? oneios_anisette_align_headers_dict(headers, targetUrl) : nil;
            NSURLRequest *alignedReq = req ? oneios_anisette_rewrite_auth_request(req) : nil;
            completion(cont, alignedHdrs, alignedReq);
        };
    orig(self, _cmd, session, taskObj, response, wrapped);
}

static void oneios_ak_session_hdrs_impl(id self, SEL _cmd, id session, id taskObj, id response, id completionObj)
{
    auto orig = reinterpret_cast<void (*)(id, SEL, id, id, id, id)>(oneios_original_ak_session_hdrs);
    if (!orig)
        return;
    auto completion = static_cast<void (^)(BOOL, NSDictionary *)>(completionObj);
    NSURLSessionTask *task =
        [taskObj isKindOfClass:[NSURLSessionTask class]] ? static_cast<NSURLSessionTask *>(taskObj) : nil;
    NSURL *url = task.currentRequest.URL ?: task.originalRequest.URL;
    if (!completion || !url || !oneios_anisette_host_matches_c(url.host.UTF8String)) {
        orig(self, _cmd, session, taskObj, response, completionObj);
        return;
    }
    void (^wrapped)(BOOL, NSDictionary *) = ^(BOOL cont, NSDictionary *headers) {
        NSDictionary *alignedHdrs = headers ? oneios_anisette_align_headers_dict(headers, url) : nil;
        completion(cont, alignedHdrs);
    };
    orig(self, _cmd, session, taskObj, response, wrapped);
}

/* Safe, zero-secret diagnostic logger for AKAuthenticationServerResponse: records only non-secret
 * protocol flags and public bag-key names (never passwords, tokens, PETs, altDSID, or 2FA codes). */
static void oneios_log_srp_response_metadata(id resp)
{
    if (!resp)
        return;
    static char s_logged_key;
    if (objc_getAssociatedObject(resp, &s_logged_key))
        return;
    objc_setAssociatedObject(resp, &s_logged_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    auto callBool = ^int(const char *selName) {
        SEL s = sel_registerName(selName);
        if (![resp respondsToSelector:s])
            return -1;
        return reinterpret_cast<BOOL (*)(id, SEL)>(objc_msgSend)(resp, s) ? 1 : 0;
    };
    auto callInt = ^long long(const char *selName) {
        SEL s = sel_registerName(selName);
        if (![resp respondsToSelector:s])
            return -999999;
        return reinterpret_cast<long long (*)(id, SEL)>(objc_msgSend)(resp, s);
    };
    auto callStr = ^NSString *(const char *selName) {
        SEL s = sel_registerName(selName);
        if (![resp respondsToSelector:s])
            return nil;
        id v = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(resp, s);
        return [v isKindOfClass:[NSString class]] ? static_cast<NSString *>(v) : nil;
    };
    auto callPresent = ^int(const char *selName) {
        SEL s = sel_registerName(selName);
        if (![resp respondsToSelector:s])
            return -1;
        id v = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(resp, s);
        if ([v isKindOfClass:[NSString class]])
            return static_cast<NSString *>(v).length > 0 ? 1 : 0;
        return v != nil ? 1 : 0;
    };
    long long ec = callInt("errorCode");
    int secAct = callBool("isSecondaryActionRequired");
    int gsEnd = callBool("isSecondaryActionURLGSEndpoint");
    int apb = callBool("allowPiggybacking");
    int fido = callBool("isFidoAuthRequired");
    int resync = callBool("isAnisetteResyncRequired");
    int reprov = callBool("isAnisetteReprovisioningRequired");
    int urlSw = callBool("isURLSwitchingRequired");
    int retry = callBool("isRetryRequired");
    NSString *secKey = callStr("secondaryActionURLKey");
    int hasPET = callPresent("passwordEquivalentToken");
    int hasMaster = callPresent("masterToken");
    os_log(OS_LOG_DEFAULT,
           "OneiOSAppleID: SRPResponse ec=%lld secAct=%d secKey=%{public}@ gsEnd=%d apb=%d fido=%d "
           "resync=%d reprov=%d urlSw=%d retry=%d hasPET=%d hasMaster=%d",
           ec, secAct, secKey ?: @"(nil)", gsEnd, apb, fido, resync, reprov, urlSw, retry, hasPET, hasMaster);
}

static id oneios_srp_init_harvester_impl(id self, SEL _cmd, id srpContext, id provider)
{
    auto orig = reinterpret_cast<id (*)(id, SEL, id, id)>(oneios_original_srp_init_harvester);
    id resp = orig ? orig(self, _cmd, srpContext, provider) : nil;
    oneios_log_srp_response_metadata(resp);
    return resp;
}

static id oneios_srp_init_impl(id self, SEL _cmd, id srpContext)
{
    auto orig = reinterpret_cast<id (*)(id, SEL, id)>(oneios_original_srp_init);
    id resp = orig ? orig(self, _cmd, srpContext) : nil;
    oneios_log_srp_response_metadata(resp);
    return resp;
}

static id oneios_srp_sec_url_key_impl(id self, SEL _cmd)
{
    auto orig = reinterpret_cast<id (*)(id, SEL)>(oneios_original_srp_sec_url_key);
    id existing = orig ? orig(self, _cmd) : nil;
    if ([existing isKindOfClass:[NSString class]] && static_cast<NSString *>(existing).length > 0)
        return existing;
    if (!oneios_anisette_url())
        return existing;

    SEL ecSel = sel_registerName("errorCode");
    SEL secSel = sel_registerName("isSecondaryActionRequired");
    SEL fidoSel = sel_registerName("isFidoAuthRequired");
    SEL masterSel = sel_registerName("masterToken");
    if (![self respondsToSelector:ecSel] || ![self respondsToSelector:secSel] || ![self respondsToSelector:masterSel])
        return existing;

    long long ec = reinterpret_cast<long long (*)(id, SEL)>(objc_msgSend)(self, ecSel);
    int secAct = reinterpret_cast<BOOL (*)(id, SEL)>(objc_msgSend)(self, secSel) ? 1 : 0;
    int fido = ([self respondsToSelector:fidoSel] &&
                reinterpret_cast<BOOL (*)(id, SEL)>(objc_msgSend)(self, fidoSel))
                   ? 1
                   : 0;
    int hasMaster = reinterpret_cast<id (*)(id, SEL)>(objc_msgSend)(self, masterSel) != nil ? 1 : 0;
    const char *fallback = oneios_ak_fallback_secondary_action_key_c(ec, secAct, fido, hasMaster, NULL);
    if (!fallback)
        return existing;

    static char s_fallback_logged_key;
    if (!objc_getAssociatedObject(self, &s_fallback_logged_key)) {
        objc_setAssociatedObject(self, &s_fallback_logged_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: SRPResponse hsc=409 omitted Status.au; routing to Apple 2FA bag key %{public}s",
               fallback);
    }
    return [NSString stringWithUTF8String:fallback];
}

static BOOL oneios_akdevice_is_vm_impl(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return NO;
}

static BOOL oneios_akdevice_strong_id_impl(id self, SEL _cmd)
{
    (void)self;
    (void)_cmd;
    return NO;
}

static void oneios_anisette_tq_provision_impl(id self, SEL _cmd, id completionObj)
{
    auto completion = static_cast<void (^)(BOOL, NSError *)>(completionObj);
    auto orig = reinterpret_cast<void (*)(id, SEL, id)>(oneios_original_anisette_tq_provision);
    if (!completion || !oneios_anisette_url()) {
        if (orig)
            orig(self, _cmd, completionObj);
        return;
    }
    oneios_anisette_fetch_async(^(id data) {
        if (data) {
            completion(YES, nil);
            return;
        }
        if (orig)
            orig(self, _cmd, completionObj);
        else
            completion(NO, oneios_appleid_error(@"Anisette provider unavailable"));
    });
}

static void oneios_anisette_fetch_impl(id self, SEL _cmd, BOOL shouldProvision, id completionObj)
{
    auto completion = static_cast<void (^)(id, NSError *)>(completionObj);
    auto orig = reinterpret_cast<void (*)(id, SEL, BOOL, id)>(oneios_original_anisette_fetch);
    if (!completion || !oneios_anisette_url()) {
        if (orig)
            orig(self, _cmd, shouldProvision, completionObj);
        return;
    }
    oneios_anisette_fetch_async(^(id data) {
        if (data) {
            completion(data, nil);
            return;
        }
        if (orig)
            orig(self, _cmd, shouldProvision, completionObj);
        else
            completion(nil, oneios_appleid_error(@"Anisette provider unavailable"));
    });
}

static void oneios_anisette_provision_impl(id self, SEL _cmd, id completionObj)
{
    auto completion = static_cast<void (^)(BOOL, NSError *)>(completionObj);
    auto orig = reinterpret_cast<void (*)(id, SEL, id)>(oneios_original_anisette_provision);
    if (!completion || !oneios_anisette_url()) {
        if (orig)
            orig(self, _cmd, completionObj);
        return;
    }
    oneios_anisette_fetch_async(^(id data) {
        if (data) {
            completion(YES, nil);
            return;
        }
        if (orig)
            orig(self, _cmd, completionObj);
        else
            completion(NO, oneios_appleid_error(@"Anisette provider unavailable"));
    });
}

static void oneios_anisette_legacy_impl(id self, SEL _cmd, id dsid, id completionObj)
{
    auto completion = static_cast<void (^)(id, NSError *)>(completionObj);
    auto orig = reinterpret_cast<void (*)(id, SEL, id, id)>(oneios_original_anisette_legacy);
    if (!completion || !oneios_anisette_url()) {
        if (orig)
            orig(self, _cmd, dsid, completionObj);
        return;
    }
    oneios_anisette_fetch_async(^(id data) {
        if (data) {
            completion(data, nil);
            return;
        }
        if (orig)
            orig(self, _cmd, dsid, completionObj);
        else
            completion(nil, oneios_appleid_error(@"Anisette provider unavailable"));
    });
}

static void oneios_anisette_sync_impl(id self, SEL _cmd, id simData, id completionObj)
{
    auto completion = static_cast<void (^)(BOOL, NSError *)>(completionObj);
    auto orig = reinterpret_cast<void (*)(id, SEL, id, id)>(oneios_original_anisette_sync);
    if (!completion || !oneios_anisette_url()) {
        if (orig)
            orig(self, _cmd, simData, completionObj);
        return;
    }
    oneios_anisette_fetch_async(^(id data) {
        if (data) {
            completion(YES, nil);
            return;
        }
        if (orig)
            orig(self, _cmd, simData, completionObj);
        else
            completion(NO, oneios_appleid_error(@"Anisette provider unavailable"));
    });
}

static BOOL oneios_appleid_activate_anisette_urlsession(Class urlSession, NSError **error)
{
    if (!urlSession || !oneios_anisette_url())
        return YES;
    static const char *const kReqArg[] = {"@", ":", "@"};
    static const char *const kReqCompArgs[] = {"@", ":", "@", "@"};
    static const char *const kGetterArgs[] = {"@", ":"};
    static const char *const kSessionAuthArgs[] = {"@", ":", "@", "@", "@", "@"};
    BOOL ok = YES;
    NSError *first = nil;
    os_unfair_lock_lock(&oneios_appleid_lock);
    oneios_try_hook(&ok, &first, urlSession, "dataTaskWithRequest:", "@", kReqArg,
                    sizeof(kReqArg) / sizeof(kReqArg[0]),
                    reinterpret_cast<IMP>(oneios_nsurl_data_task_impl), &oneios_original_nsurl_data_task,
                    &oneios_nsurl_data_task_hooked, @"-[NSURLSession dataTaskWithRequest:]");
    oneios_try_hook(&ok, &first, urlSession, "dataTaskWithRequest:completionHandler:", "@", kReqCompArgs,
                    sizeof(kReqCompArgs) / sizeof(kReqCompArgs[0]),
                    reinterpret_cast<IMP>(oneios_nsurl_data_task_completion_impl),
                    &oneios_original_nsurl_data_task_completion, &oneios_nsurl_data_task_completion_hooked,
                    @"-[NSURLSession dataTaskWithRequest:completionHandler:]");
    Class akDevice = objc_getClass("AKDevice");
    if (akDevice) {
        oneios_try_hook(&ok, &first, akDevice, "uniqueDeviceIdentifier", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_udid_impl), &oneios_original_akdevice_udid,
                        &oneios_akdevice_udid_hooked, @"-[AKDevice uniqueDeviceIdentifier]");
        oneios_try_hook(&ok, &first, akDevice, "provisioningDeviceIdentifier", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_prov_id_impl), &oneios_original_akdevice_prov_id,
                        &oneios_akdevice_prov_id_hooked, @"-[AKDevice provisioningDeviceIdentifier]");
        oneios_try_hook(&ok, &first, akDevice, "isVirtualMachine", "BOOL", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_is_vm_impl), &oneios_original_akdevice_is_vm,
                        &oneios_akdevice_is_vm_hooked, @"-[AKDevice isVirtualMachine]");
        oneios_try_hook(&ok, &first, akDevice, "isStrongDeviceIdentitySupported", "BOOL", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_strong_id_impl), &oneios_original_akdevice_strong_id,
                        &oneios_akdevice_strong_id_hooked, @"-[AKDevice isStrongDeviceIdentitySupported]");
    }
    Class mutableReq = objc_getClass("NSMutableURLRequest");
    if (mutableReq) {
        oneios_try_hook(&ok, &first, mutableReq, "ak_addLocalUserUUIDHashHeader", "v", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_req_add_lu_hash_impl), &oneios_original_req_add_lu_hash,
                        &oneios_req_add_lu_hash_hooked,
                        @"-[NSMutableURLRequest ak_addLocalUserUUIDHashHeader]");
    }
    Class akSession = objc_getClass("AKAppleIDSession");
    if (akSession) {
        oneios_try_hook(&ok, &first, akSession,
                        "URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:", "v",
                        kSessionAuthArgs, sizeof(kSessionAuthArgs) / sizeof(kSessionAuthArgs[0]),
                        reinterpret_cast<IMP>(oneios_ak_session_req_or_hdrs_impl),
                        &oneios_original_ak_session_req_or_hdrs, &oneios_ak_session_req_or_hdrs_hooked,
                        @"-[AKAppleIDSession URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:]");
        oneios_try_hook(&ok, &first, akSession,
                        "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", "v",
                        kSessionAuthArgs, sizeof(kSessionAuthArgs) / sizeof(kSessionAuthArgs[0]),
                        reinterpret_cast<IMP>(oneios_ak_session_hdrs_impl), &oneios_original_ak_session_hdrs,
                        &oneios_ak_session_hdrs_hooked,
                        @"-[AKAppleIDSession URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

static BOOL oneios_appleid_activate_anisette(Class nativeAnisetteService, Class anisetteDataClass, NSError **error)
{
    if (!nativeAnisetteService || !anisetteDataClass || !oneios_anisette_url())
        return YES;
    static const char *const kFetchArgs[] = {"@", ":", "BOOL", "@"};
    static const char *const kProvisionArgs[] = {"@", ":", "@"};
    static const char *const kTwoObjArgs[] = {"@", ":", "@", "@"};
    static const char *const kErrOutArgs[] = {"@", ":", "^@"};
    static const char *const kIntErrOutArgs[] = {"@", ":", "INT", "^@"};
    static const char *const kGetterArgs[] = {"@", ":"};
    BOOL ok = YES;
    NSError *first = nil;
    os_unfair_lock_lock(&oneios_appleid_lock);
    oneios_anisette_data_class = anisetteDataClass;
    oneios_try_hook(&ok, &first, nativeAnisetteService,
                    "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", "v", kFetchArgs,
                    sizeof(kFetchArgs) / sizeof(kFetchArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_fetch_impl), &oneios_original_anisette_fetch,
                    &oneios_anisette_fetch_hooked,
                    @"-[AKNativeAnisetteService fetchAnisetteDataAndProvisionIfNecessary:withCompletion:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService, "provisionAnisetteWithCompletion:", "v", kProvisionArgs,
                    sizeof(kProvisionArgs) / sizeof(kProvisionArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_provision_impl), &oneios_original_anisette_provision,
                    &oneios_anisette_provision_hooked,
                    @"-[AKNativeAnisetteService provisionAnisetteWithCompletion:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService, "legacyAnisetteDataForDSID:withCompletion:", "v",
                    kTwoObjArgs, sizeof(kTwoObjArgs) / sizeof(kTwoObjArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_legacy_impl), &oneios_original_anisette_legacy,
                    &oneios_anisette_legacy_hooked,
                    @"-[AKNativeAnisetteService legacyAnisetteDataForDSID:withCompletion:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService, "syncAnisetteWithSIMData:completion:", "v",
                    kTwoObjArgs, sizeof(kTwoObjArgs) / sizeof(kTwoObjArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_sync_impl), &oneios_original_anisette_sync,
                    &oneios_anisette_sync_hooked,
                    @"-[AKNativeAnisetteService syncAnisetteWithSIMData:completion:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService,
                    "_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:", "@", kErrOutArgs,
                    sizeof(kErrOutArgs) / sizeof(kErrOutArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_tq_last_impl), &oneios_original_anisette_tq_last,
                    &oneios_anisette_tq_last_hooked,
                    @"-[AKNativeAnisetteService _tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService, "_tq_anisetteDataForDSID:withError:", "@", kIntErrOutArgs,
                    sizeof(kIntErrOutArgs) / sizeof(kIntErrOutArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_tq_dsid_impl), &oneios_original_anisette_tq_dsid,
                    &oneios_anisette_tq_dsid_hooked,
                    @"-[AKNativeAnisetteService _tq_anisetteDataForDSID:withError:]");
    oneios_try_hook(&ok, &first, nativeAnisetteService, "_tq_provisionAnisetteWithCompletion:", "v", kProvisionArgs,
                    sizeof(kProvisionArgs) / sizeof(kProvisionArgs[0]),
                    reinterpret_cast<IMP>(oneios_anisette_tq_provision_impl), &oneios_original_anisette_tq_provision,
                    &oneios_anisette_tq_provision_hooked,
                    @"-[AKNativeAnisetteService _tq_provisionAnisetteWithCompletion:]");
    Class akDevice = objc_getClass("AKDevice");
    if (akDevice) {
        oneios_try_hook(&ok, &first, akDevice, "uniqueDeviceIdentifier", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_udid_impl), &oneios_original_akdevice_udid,
                        &oneios_akdevice_udid_hooked, @"-[AKDevice uniqueDeviceIdentifier]");
        oneios_try_hook(&ok, &first, akDevice, "provisioningDeviceIdentifier", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_prov_id_impl), &oneios_original_akdevice_prov_id,
                        &oneios_akdevice_prov_id_hooked, @"-[AKDevice provisioningDeviceIdentifier]");
        oneios_try_hook(&ok, &first, akDevice, "isVirtualMachine", "BOOL", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_is_vm_impl), &oneios_original_akdevice_is_vm,
                        &oneios_akdevice_is_vm_hooked, @"-[AKDevice isVirtualMachine]");
        oneios_try_hook(&ok, &first, akDevice, "isStrongDeviceIdentitySupported", "BOOL", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_akdevice_strong_id_impl), &oneios_original_akdevice_strong_id,
                        &oneios_akdevice_strong_id_hooked, @"-[AKDevice isStrongDeviceIdentitySupported]");
    }
    Class mutableReq = objc_getClass("NSMutableURLRequest");
    if (mutableReq) {
        oneios_try_hook(&ok, &first, mutableReq, "ak_addLocalUserUUIDHashHeader", "v", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_req_add_lu_hash_impl), &oneios_original_req_add_lu_hash,
                        &oneios_req_add_lu_hash_hooked,
                        @"-[NSMutableURLRequest ak_addLocalUserUUIDHashHeader]");
    }
    Class srpResp = objc_getClass("AKAuthenticationServerResponse");
    if (srpResp) {
        static const char *const kSrpInitArgs[] = {"@", ":", "@"};
        static const char *const kSrpInitHarvesterArgs[] = {"@", ":", "@", "@"};
        oneios_try_hook(&ok, &first, srpResp, "initWithSRPContext:scopedTokenHarvesterProvider:", "@",
                        kSrpInitHarvesterArgs, sizeof(kSrpInitHarvesterArgs) / sizeof(kSrpInitHarvesterArgs[0]),
                        reinterpret_cast<IMP>(oneios_srp_init_harvester_impl), &oneios_original_srp_init_harvester,
                        &oneios_srp_init_harvester_hooked,
                        @"-[AKAuthenticationServerResponse initWithSRPContext:scopedTokenHarvesterProvider:]");
        oneios_try_hook(&ok, &first, srpResp, "initWithSRPContext:", "@", kSrpInitArgs,
                        sizeof(kSrpInitArgs) / sizeof(kSrpInitArgs[0]),
                        reinterpret_cast<IMP>(oneios_srp_init_impl), &oneios_original_srp_init,
                        &oneios_srp_init_hooked, @"-[AKAuthenticationServerResponse initWithSRPContext:]");
        oneios_try_hook(&ok, &first, srpResp, "secondaryActionURLKey", "@", kGetterArgs,
                        sizeof(kGetterArgs) / sizeof(kGetterArgs[0]),
                        reinterpret_cast<IMP>(oneios_srp_sec_url_key_impl), &oneios_original_srp_sec_url_key,
                        &oneios_srp_sec_url_key_hooked,
                        @"-[AKAuthenticationServerResponse secondaryActionURLKey]");
    }
    Class urlSession = objc_getClass("NSURLSession");
    if (urlSession) {
        static const char *const kReqArg[] = {"@", ":", "@"};
        static const char *const kReqCompArgs[] = {"@", ":", "@", "@"};
        oneios_try_hook(&ok, &first, urlSession, "dataTaskWithRequest:", "@", kReqArg,
                        sizeof(kReqArg) / sizeof(kReqArg[0]),
                        reinterpret_cast<IMP>(oneios_nsurl_data_task_impl), &oneios_original_nsurl_data_task,
                        &oneios_nsurl_data_task_hooked, @"-[NSURLSession dataTaskWithRequest:]");
        oneios_try_hook(&ok, &first, urlSession, "dataTaskWithRequest:completionHandler:", "@", kReqCompArgs,
                        sizeof(kReqCompArgs) / sizeof(kReqCompArgs[0]),
                        reinterpret_cast<IMP>(oneios_nsurl_data_task_completion_impl),
                        &oneios_original_nsurl_data_task_completion, &oneios_nsurl_data_task_completion_hooked,
                        @"-[NSURLSession dataTaskWithRequest:completionHandler:]");
    }
    if (!oneios_anisette_logged_hooked) {
        oneios_anisette_logged_hooked = YES;
        os_log(OS_LOG_DEFAULT,
               "OneiOSAppleID: hooked Anisette+AKDevice+Req+URLSession (tqLast=%d tqDsid=%d udid=%d luHdr=%d dt=%d dtc=%d)",
               oneios_anisette_tq_last_hooked ? 1 : 0, oneios_anisette_tq_dsid_hooked ? 1 : 0,
               oneios_akdevice_udid_hooked ? 1 : 0, oneios_req_add_lu_hash_hooked ? 1 : 0,
               oneios_nsurl_data_task_hooked ? 1 : 0, oneios_nsurl_data_task_completion_hooked ? 1 : 0);
    }
    os_unfair_lock_unlock(&oneios_appleid_lock);
    if (!ok && error)
        *error = first;
    return ok;
}

#if ONEIOS_APPLEID_TEST
void oneios_appleid_reset_for_test(void)
{
    os_unfair_lock_lock(&oneios_appleid_lock);
    oneios_original_acd_add = NULL;
    oneios_original_acd_update = NULL;
    oneios_original_acd_mgr_add = NULL;
    oneios_original_acd_mgr_set = NULL;
    oneios_original_array_for_key = NULL;
    oneios_original_bag_value = NULL;
    oneios_bag_value_class = Nil;
    oneios_failing_bag_value_class = Nil;
    oneios_frozen_bag_value_imp = NULL;
    [oneios_refused_hooks removeAllObjects];
    oneios_acd_add_hooked = NO;
    oneios_acd_update_hooked = NO;
    oneios_acd_mgr_add_hooked = NO;
    oneios_acd_mgr_set_hooked = NO;
    oneios_bag_array_hooked = NO;
    oneios_bag_value_hooked = NO;
    oneios_fairplay_agent_hooked = NO;
    oneios_original_ssv_signature_with_data = NULL;
    oneios_original_ssv_sign_data_completion = NULL;
    oneios_original_ams_data_task_signpost = NULL;
    oneios_original_ams_data_task_completion = NULL;
    oneios_original_ams_data_task = NULL;
    oneios_original_ac_set_storefront = NULL;
    oneios_original_ac_set_storefront_media_type = NULL;
    oneios_original_http_value_for_header_field = NULL;
    oneios_original_http_all_header_fields = NULL;
    oneios_original_reverse_push_sampling_percentage = NULL;
    oneios_original_set_reverse_push_type = NULL;
    oneios_original_reverse_push_type = NULL;
    oneios_original_store_protocol_decode = NULL;
    oneios_ssv_signature_with_data_hooked = NO;
    oneios_ssv_sign_data_completion_hooked = NO;
    oneios_ams_data_task_signpost_hooked = NO;
    oneios_ams_data_task_completion_hooked = NO;
    oneios_ams_data_task_hooked = NO;
    oneios_ac_set_storefront_hooked = NO;
    oneios_ac_set_storefront_media_type_hooked = NO;
    oneios_http_value_for_header_field_hooked = NO;
    oneios_http_all_header_fields_hooked = NO;
    oneios_reverse_push_sampling_percentage_hooked = NO;
    oneios_set_reverse_push_type_hooked = NO;
    oneios_reverse_push_type_hooked = NO;
    oneios_store_protocol_decode_hooked = NO;
    oneios_original_anisette_fetch = NULL;
    oneios_original_anisette_provision = NULL;
    oneios_original_anisette_legacy = NULL;
    oneios_original_anisette_sync = NULL;
    oneios_anisette_data_class = Nil;
    oneios_anisette_fetch_hooked = NO;
    oneios_anisette_provision_hooked = NO;
    oneios_anisette_legacy_hooked = NO;
    oneios_anisette_sync_hooked = NO;
    oneios_original_srp_init_harvester = NULL;
    oneios_original_srp_init = NULL;
    oneios_original_srp_sec_url_key = NULL;
    oneios_original_ak_session_req_or_hdrs = NULL;
    oneios_original_ak_session_hdrs = NULL;
    oneios_srp_init_harvester_hooked = NO;
    oneios_srp_init_hooked = NO;
    oneios_srp_sec_url_key_hooked = NO;
    oneios_ak_session_req_or_hdrs_hooked = NO;
    oneios_ak_session_hdrs_hooked = NO;
    oneios_anisette_logged_active = NO;
    os_unfair_lock_lock(&oneios_store_compat_cache_lock);
    oneios_store_compat_cache = nil;
    os_unfair_lock_unlock(&oneios_store_compat_cache_lock);
    os_unfair_lock_unlock(&oneios_appleid_lock);
}
#else
/*
 * Probe whether OneiOS's hosted kernel FairPlayIOKit bridge (0118) is active.
 * Mirrors tools/sapd/fairplay_serve.c so this dylib stays decoupled from IOKit at link time.
 */
static BOOL oneios_kernel_has_fairplay_bridge(void)
{
    typedef void *(*matching_fn_t)(const char *);
    typedef mach_port_t (*get_service_fn_t)(mach_port_t, void *);
    typedef kern_return_t (*obj_release_fn_t)(mach_port_t);

    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!iokit)
        return NO;
    auto fnMatching = reinterpret_cast<matching_fn_t>(dlsym(iokit, "IOServiceMatching"));
    auto fnGet = reinterpret_cast<get_service_fn_t>(dlsym(iokit, "IOServiceGetMatchingService"));
    auto fnRelease = reinterpret_cast<obj_release_fn_t>(dlsym(iokit, "IOObjectRelease"));
    if (!fnMatching || !fnGet || !fnRelease)
        return NO;

    static const char *const kDrivers[] = {"com_apple_driver_FairPlayIOKit", "AvpFairPlayDriver"};
    for (size_t i = 0; i < sizeof(kDrivers) / sizeof(kDrivers[0]); ++i) {
        void *match = fnMatching(kDrivers[i]);
        if (match) {
            mach_port_t svc = fnGet(MACH_PORT_NULL, match);
            if (MACH_PORT_VALID(svc)) {
                (void)fnRelease(svc);
                return YES;
            }
        }
    }
    return NO;
}

static OSStatus oneios_sec_item_add(CFDictionaryRef attributes, CFTypeRef *result)
{
    if (oneios_active_roles & kOneiOSAppleIDRoleKeychain) {
        CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes(attributes);
        if (fixed) {
            OSStatus status = SecItemAdd(fixed, result);
            CFRelease(fixed);
            return status;
        }
    }
    return SecItemAdd(attributes, result);
}

static OSStatus oneios_sec_item_update(CFDictionaryRef query, CFDictionaryRef attributesToUpdate)
{
    if (oneios_active_roles & kOneiOSAppleIDRoleKeychain) {
        CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes(attributesToUpdate);
        if (fixed) {
            OSStatus status = SecItemUpdate(query, fixed);
            CFRelease(fixed);
            return status;
        }
    }
    return SecItemUpdate(query, attributesToUpdate);
}

static SecKeyRef oneios_sec_key_create_random_key(CFDictionaryRef parameters, CFErrorRef *error)
{
    if (parameters && (oneios_active_roles & kOneiOSAppleIDRoleKeychain)) {
        CFTypeRef tokenId = CFDictionaryGetValue(parameters, kSecAttrTokenID);
        int isSep = (tokenId != NULL && CFGetTypeID(tokenId) == CFStringGetTypeID() &&
                     CFEqual(tokenId, kSecAttrTokenIDSecureEnclave))
                        ? 1
                        : 0;
        if (oneios_appleid_should_downgrade_sep_random_key_c(1, getenv("ONEIOS_APPLEID_SOFT_SEP_KEY"), isSep)) {
            CFDictionaryRef downgraded = oneios_appleid_downgrade_keychain_attributes(parameters);
            CFMutableDictionaryRef soft = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0,
                                                                        downgraded ? downgraded : parameters);
            if (downgraded)
                CFRelease(downgraded);
            if (soft) {
                CFDictionaryRemoveValue(soft, kSecAttrTokenID);
                CFDictionaryRemoveValue(soft, kSecAttrAccessControl);
                SecKeyRef key = SecKeyCreateRandomKey(soft, error);
                CFRelease(soft);
                return key;
            }
        } else if (!isSep) {
            CFDictionaryRef fixed = oneios_appleid_downgrade_keychain_attributes(parameters);
            if (fixed) {
                SecKeyRef key = SecKeyCreateRandomKey(fixed, error);
                CFRelease(fixed);
                return key;
            }
        }
    }
    return SecKeyCreateRandomKey(parameters, error);
}

__attribute__((used)) static const struct {
    const void *replacement;
    const void *original;
} oneios_sec_interpose[] __attribute__((section("__DATA,__interpose"))) = {
    {reinterpret_cast<const void *>(oneios_sec_item_add), reinterpret_cast<const void *>(SecItemAdd)},
    {reinterpret_cast<const void *>(oneios_sec_item_update), reinterpret_cast<const void *>(SecItemUpdate)},
    {reinterpret_cast<const void *>(oneios_sec_key_create_random_key),
     reinterpret_cast<const void *>(SecKeyCreateRandomKey)},
};

static void oneios_appleid_apply(void)
{
    @autoreleasepool {
        NSError *error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleKeychain) &&
            !oneios_appleid_activate_keychain_classes(objc_getClass("ACDKeychain"), objc_getClass("ACDKeychainManager"),
                                                      &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleKeychain) &&
            !oneios_appleid_activate_anisette(objc_getClass("AKNativeAnisetteService"),
                                              objc_getClass("AKAnisetteData"), &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleBagShim) &&
            !oneios_appleid_activate_bag_shim(objc_getClass("ISAMSBagShim"), objc_getClass("AMSBagValue"),
                                              objc_getClass("AMSFailingBagValue"), &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        error = nil;
        if ((oneios_active_roles & kOneiOSAppleIDRoleFairPlay) &&
            !oneios_appleid_activate_fairplay_agent(objc_getClass("AMSUserAgent"), &error)) {
            os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
        if (oneios_active_roles & kOneiOSAppleIDRoleStore) {
            /* 0. Align gsa.apple.com / idmsa.apple.com headers in Store/RUI processes (e.g. AppStore's
             *    RUIController calling /auth/verify/trusteddevice during 2FA) with the active external
             *    Anisette provider so client-info and device-id match akd's SRP session. */
            error = nil;
            if (!oneios_appleid_activate_anisette_urlsession(objc_getClass("NSURLSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 1. SSV FairPlay SAP + lazy-loaded AMSMescal signing -> loopback sapd. */
            error = nil;
            if (!oneios_appleid_activate_store_signing(objc_getClass("SSVFairPlaySAPSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            error = nil;
            if (!oneios_appleid_activate_mescal(objc_getClass("AMSMescal"), objc_getClass("AMSMescalSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 2. One consistent store User-Agent across MZAuth, pd.itunes, entitlements.itunes
             *    and buyProduct (X-Token/UA binding). */
            error = nil;
            if (!oneios_appleid_activate_store_user_agent(objc_getClass("AMSURLSession"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 3. Storefront normalization (,32 -> ,29): kills the storefront ping-pong
             *    bag-invalidation loop after MZAuth. */
            error = nil;
            if (!oneios_appleid_activate_storefront(objc_getClass("ACAccount"), objc_getClass("NSHTTPURLResponse"),
                                                    &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 4. APSR reverse-push disable (kills a 30 s IDS timeout on buyProduct). */
            error = nil;
            if (!oneios_appleid_activate_reverse_push(objc_getClass("AMSPurchaseProtocolHandler"),
                                                      objc_getClass("AMSURLRequestProperties"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
            /* 5. Store download path (opt-in: ONEIOS_STORE_DOWNLOAD=1 until phone-proven). */
            error = nil;
            if (!oneios_appleid_activate_store_download(objc_getClass("AMSURLProtocolHandler"), &error))
                os_log_error(OS_LOG_DEFAULT, "OneiOSAppleID: %{public}@", error);
        }
    }
}

static void oneios_appleid_image_added(const struct mach_header *header, intptr_t slide)
{
    (void)header;
    (void)slide;
    oneios_appleid_apply();
}

__attribute__((constructor)) static void oneios_appleid_start(void)
{
    const char *name = getprogname();
    unsigned roles = oneios_appleid_roles_for_process(name);
    if (roles == kOneiOSAppleIDRoleNone)
        return;
    if (roles & kOneiOSAppleIDRoleFairPlay) {
        BOOL hasBridge = oneios_kernel_has_fairplay_bridge();
        const char *envOverride = getenv("ONEIOS_APPLEID_BYPASS_FAIRPLAY");
        if (!oneios_appleid_should_bypass_fairplay_agent(hasBridge, envOverride)) {
            roles &= ~kOneiOSAppleIDRoleFairPlay;
            os_log(OS_LOG_DEFAULT,
                   "OneiOSAppleID: keeping native AMSUserAgent FairPlay device type in %{public}s "
                   "(kernel 0118 FairPlay bridge present=%d)",
                   name ? name : "?", hasBridge ? 1 : 0);
        }
    }
    oneios_active_roles = roles;
    if (oneios_active_roles == kOneiOSAppleIDRoleNone)
        return;
    _dyld_register_func_for_add_image(oneios_appleid_image_added);
}
#endif
