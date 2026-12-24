// SPDX-License-Identifier: BSD-2-Clause-Patent
// Native on-device iOS bundle ad-hoc signer and dynamic TrustCache loader.

#import <Foundation/Foundation.h>

#include "oneios_adhocsign.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

static pthread_mutex_t g_trust_mutex = PTHREAD_MUTEX_INITIALIZER;

static void __attribute__((format(printf, 3, 4))) set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static void __attribute__((format(printf, 1, 2))) log_line(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s\n", msg);
    fflush(stderr);
}

static int load_trustcache_sysctl(const uint8_t (*hashes)[ONEIOS_CDHASH_LEN],
                                  size_t count,
                                  char *err_buf,
                                  size_t err_cap) {
    if (count == 0) {
        return 0;
    }
    uint8_t *tc_buf = NULL;
    size_t tc_len = 0;
    if (oneios_trustcache_build_v2(hashes, count, &tc_buf, &tc_len) != 0) {
        set_err(err_buf, err_cap, "failed to build v2 TrustCache for %zu hashes", count);
        return -1;
    }
    int rc = sysctlbyname(ONEIOS_TRUST_LOAD_SYSCTL, NULL, NULL, tc_buf, tc_len);
    int saved = errno;
    free(tc_buf);
    if (rc != 0) {
        if (saved == ENOENT || saved == ENOTSUP) {
            static int s_logged_no_trust_sysctl = 0;
            if (!s_logged_no_trust_sysctl) {
                s_logged_no_trust_sysctl = 1;
                log_line("oneios-ipa: %s absent (%s); native iKernel runs ad-hoc signed Mach-Os without a TrustCache",
                         ONEIOS_TRUST_LOAD_SYSCTL,
                         strerror(saved));
            }
            return 0;
        }
        set_err(err_buf,
                err_cap,
                "sysctlbyname(%s, %zu bytes, %zu hashes) failed: %s (errno=%d)",
                ONEIOS_TRUST_LOAD_SYSCTL,
                tc_len,
                count,
                strerror(saved),
                saved);
        return -1;
    }
    return 0;
}

int oneios_trust_reload_file(const char *trust_file_path,
                             size_t *loaded_count_out,
                             char *err_buf,
                             size_t err_cap) {
    const char *path = (trust_file_path && trust_file_path[0] != '\0') ? trust_file_path : ONEIOS_USER_TRUST_FILE;
    if (loaded_count_out) {
        *loaded_count_out = 0;
    }

    pthread_mutex_lock(&g_trust_mutex);
    uint8_t (*all_hashes)[ONEIOS_CDHASH_LEN] = NULL;
    size_t all_count = 0;
    if (oneios_trustfile_merge_and_read(path, NULL, 0, &all_hashes, &all_count) != 0) {
        int saved = errno;
        pthread_mutex_unlock(&g_trust_mutex);
        set_err(err_buf, err_cap, "failed to read trust file %s: %s", path, strerror(saved));
        return -1;
    }

    int rc = 0;
    if (all_count > 0) {
        rc = load_trustcache_sysctl((const uint8_t (*)[ONEIOS_CDHASH_LEN])all_hashes, all_count, err_buf, err_cap);
    }
    free(all_hashes);
    pthread_mutex_unlock(&g_trust_mutex);

    if (rc == 0 && loaded_count_out) {
        *loaded_count_out = all_count;
    }
    return rc;
}

int oneios_trust_register_hashes(const char *trust_file_path,
                                 const uint8_t (*hashes)[ONEIOS_CDHASH_LEN],
                                 size_t count,
                                 size_t *total_count_out,
                                 char *err_buf,
                                 size_t err_cap) {
    const char *path = (trust_file_path && trust_file_path[0] != '\0') ? trust_file_path : ONEIOS_USER_TRUST_FILE;
    if (total_count_out) {
        *total_count_out = 0;
    }
    if (count == 0) {
        return oneios_trust_reload_file(path, total_count_out, err_buf, err_cap);
    }

    pthread_mutex_lock(&g_trust_mutex);
    uint8_t (*all_hashes)[ONEIOS_CDHASH_LEN] = NULL;
    size_t all_count = 0;
    if (oneios_trustfile_merge_and_read(path, hashes, count, &all_hashes, &all_count) != 0) {
        int saved = errno;
        pthread_mutex_unlock(&g_trust_mutex);
        set_err(err_buf, err_cap, "failed to update trust file %s: %s", path, strerror(saved));
        return -1;
    }
    int rc = load_trustcache_sysctl((const uint8_t (*)[ONEIOS_CDHASH_LEN])all_hashes, all_count, err_buf, err_cap);
    free(all_hashes);
    pthread_mutex_unlock(&g_trust_mutex);

    if (rc == 0 && total_count_out) {
        *total_count_out = all_count;
    }
    return rc;
}

size_t oneios_trust_file_count(const char *trust_file_path) {
    const char *path = (trust_file_path && trust_file_path[0] != '\0') ? trust_file_path : ONEIOS_USER_TRUST_FILE;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        return 0;
    }
    return (size_t)st.st_size / ONEIOS_CDHASH_LEN;
}

// ---------------------------------------------------------------------------
// Bundle helpers
// ---------------------------------------------------------------------------

typedef struct {
    uint8_t (*items)[ONEIOS_CDHASH_LEN];
    size_t count;
    size_t cap;
} hash_vec_t;

static int hash_vec_push(hash_vec_t *vec, const uint8_t h[ONEIOS_CDHASH_LEN]) {
    if (vec->count == vec->cap) {
        size_t new_cap = vec->cap ? vec->cap * 2U : 32U;
        uint8_t (*n)[ONEIOS_CDHASH_LEN] =
            (uint8_t (*)[ONEIOS_CDHASH_LEN])realloc(vec->items, new_cap * ONEIOS_CDHASH_LEN);
        if (!n) {
            return -1;
        }
        vec->items = n;
        vec->cap = new_cap;
    }
    memcpy(vec->items[vec->count++], h, ONEIOS_CDHASH_LEN);
    return 0;
}

// Returns "PlugIns/<Name>.appex" or "Extensions/<Name>.appex" if relPath lies inside an appex bundle, else nil.
static NSString *enclosing_plugin_dir(NSString *relPath) {
    NSArray<NSString *> *prefixes = @[@"PlugIns/", @"Extensions/"];
    for (NSString *prefix in prefixes) {
        if (![relPath hasPrefix:prefix]) {
            continue;
        }
        NSString *rest = [relPath substringFromIndex:prefix.length];
        NSRange slash = [rest rangeOfString:@"/"];
        NSString *first = (slash.location == NSNotFound) ? rest : [rest substringToIndex:slash.location];
        if ([first hasSuffix:@".appex"]) {
            return [prefix stringByAppendingString:first];
        }
    }
    return nil;
}

static NSString *bundle_executable_name(NSString *bundleDir) {
    NSString *plistPath = [bundleDir stringByAppendingPathComponent:@"Info.plist"];
    NSData *data = [NSData dataWithContentsOfFile:plistPath];
    if (!data) {
        return nil;
    }
    id obj = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:NULL];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        return nil;
    }
    id execName = [(NSDictionary *)obj objectForKey:@"CFBundleExecutable"];
    if ([execName isKindOfClass:[NSString class]] && [(NSString *)execName length] > 0) {
        return (NSString *)execName;
    }
    return nil;
}

static int write_data_fresh_vnode(NSString *path, NSData *data) {
    const char *cpath = [path fileSystemRepresentation];
    size_t plen = strlen(cpath);
    char *tmp = (char *)malloc(plen + 32U);
    if (!tmp) {
        return -1;
    }
    snprintf(tmp, plen + 32U, "%s.oneios-cr-tmp", cpath);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) {
        free(tmp);
        return -1;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t rem = data.length;
    while (rem > 0) {
        ssize_t w = write(fd, bytes, rem);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(tmp);
            free(tmp);
            return -1;
        }
        bytes += (size_t)w;
        rem -= (size_t)w;
    }
    (void)fchmod(fd, 0644);
    if (close(fd) != 0 || rename(tmp, cpath) != 0) {
        unlink(tmp);
        free(tmp);
        return -1;
    }
    free(tmp);
    return 0;
}

// Updates _CodeSignature/CodeResources for bundleDir on a fresh vnode:
// - drops entries whose files were removed (e.g. stripped encrypted plugins),
// - recomputes SHA-1 / SHA-256 for any path in modifiedRelPaths.
// Returns 1 if CodeResources exists and is valid (updated or unchanged), 0 if absent, -1 on error.
static int update_code_resources(NSString *bundleDir,
                                 NSSet<NSString *> *modifiedRelPaths,
                                 char *err_buf,
                                 size_t err_cap) {
    NSString *crPath = [bundleDir stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:crPath]) {
        return 0;
    }
    NSData *raw = [NSData dataWithContentsOfFile:crPath];
    if (!raw) {
        set_err(err_buf, err_cap, "cannot read %s", crPath.UTF8String);
        return -1;
    }
    NSError *plistErr = nil;
    id root = [NSPropertyListSerialization propertyListWithData:raw
                                                        options:NSPropertyListMutableContainersAndLeaves
                                                         format:NULL
                                                          error:&plistErr];
    if (![root isKindOfClass:[NSMutableDictionary class]]) {
        set_err(err_buf,
                err_cap,
                "invalid CodeResources plist at %s: %s",
                crPath.UTF8String,
                plistErr ? plistErr.localizedDescription.UTF8String : "not a dict");
        return -1;
    }

    NSMutableDictionary *dict = (NSMutableDictionary *)root;
    BOOL changed = NO;

    id filesObj = dict[@"files"];
    if ([filesObj isKindOfClass:[NSMutableDictionary class]]) {
        NSMutableDictionary *files = (NSMutableDictionary *)filesObj;
        NSArray<NSString *> *keys = [files allKeys];
        for (NSString *rel in keys) {
            NSString *full = [bundleDir stringByAppendingPathComponent:rel];
            if (![fm fileExistsAtPath:full]) {
                [files removeObjectForKey:rel];
                changed = YES;
                continue;
            }
            if ([modifiedRelPaths containsObject:rel]) {
                uint8_t sha1[ONEIOS_SHA1_LEN];
                if (oneios_sha1_file([full fileSystemRepresentation], sha1) != 0) {
                    set_err(err_buf, err_cap, "failed to hash %s for CodeResources", full.UTF8String);
                    return -1;
                }
                NSData *h1 = [NSData dataWithBytes:sha1 length:sizeof(sha1)];
                id existing = files[rel];
                if ([existing isKindOfClass:[NSMutableDictionary class]]) {
                    [(NSMutableDictionary *)existing setObject:h1 forKey:@"hash"];
                } else {
                    files[rel] = h1;
                }
                changed = YES;
            }
        }
    }

    id files2Obj = dict[@"files2"];
    if ([files2Obj isKindOfClass:[NSMutableDictionary class]]) {
        NSMutableDictionary *files2 = (NSMutableDictionary *)files2Obj;
        NSArray<NSString *> *keys = [files2 allKeys];
        for (NSString *rel in keys) {
            NSString *full = [bundleDir stringByAppendingPathComponent:rel];
            if (![fm fileExistsAtPath:full]) {
                [files2 removeObjectForKey:rel];
                changed = YES;
                continue;
            }
            if ([modifiedRelPaths containsObject:rel]) {
                uint8_t sha1[ONEIOS_SHA1_LEN];
                uint8_t sha256[ONEIOS_SHA256_LEN];
                if (oneios_sha1_file([full fileSystemRepresentation], sha1) != 0 ||
                    oneios_sha256_file([full fileSystemRepresentation], sha256) != 0) {
                    set_err(err_buf, err_cap, "failed to hash %s for CodeResources files2", full.UTF8String);
                    return -1;
                }
                NSData *h1 = [NSData dataWithBytes:sha1 length:sizeof(sha1)];
                NSData *h2 = [NSData dataWithBytes:sha256 length:sizeof(sha256)];
                id existing = files2[rel];
                if ([existing isKindOfClass:[NSMutableDictionary class]]) {
                    NSMutableDictionary *entry = (NSMutableDictionary *)existing;
                    if (entry[@"hash"] != nil) {
                        entry[@"hash"] = h1;
                    }
                    entry[@"hash2"] = h2;
                } else {
                    files2[rel] = [NSMutableDictionary dictionaryWithObjectsAndKeys:h1, @"hash", h2, @"hash2", nil];
                }
                changed = YES;
            }
        }
    }

    if (changed) {
        NSError *serErr = nil;
        NSData *outData = [NSPropertyListSerialization dataWithPropertyList:dict
                                                                     format:NSPropertyListXMLFormat_v1_0
                                                                    options:0
                                                                      error:&serErr];
        if (!outData) {
            set_err(err_buf,
                    err_cap,
                    "failed to serialize CodeResources at %s: %s",
                    crPath.UTF8String,
                    serErr ? serErr.localizedDescription.UTF8String : "unknown");
            return -1;
        }
        if (write_data_fresh_vnode(crPath, outData) != 0) {
            set_err(err_buf, err_cap, "failed to write %s on fresh vnode: %s", crPath.UTF8String, strerror(errno));
            return -1;
        }
    }
    return 1;
}

static NSUInteger slash_depth(NSString *relPath) {
    NSUInteger depth = 0;
    NSUInteger len = relPath.length;
    for (NSUInteger i = 0; i < len; i++) {
        if ([relPath characterAtIndex:i] == '/') {
            depth++;
        }
    }
    return depth;
}

// Collects relative paths (from rootDir) of all regular Mach-O files and records max_cryptid.
static int collect_bundle_machos(NSString *rootDir,
                                 NSMutableArray<NSString *> *relPathsOut,
                                 NSMutableDictionary<NSString *, NSNumber *> *cryptidsOut,
                                 char *err_buf,
                                 size_t err_cap) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:rootDir];
    if (!en) {
        set_err(err_buf, err_cap, "cannot enumerate bundle %s", rootDir.UTF8String);
        return -1;
    }
    for (NSString *rel in en) {
        NSString *full = [rootDir stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat([full fileSystemRepresentation], &st) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            continue;
        }
        if (!S_ISREG(st.st_mode) || st.st_size < 32) {
            continue;
        }
        int is_macho = 0;
        uint32_t max_cid = 0;
        if (oneios_macho_inspect([full fileSystemRepresentation], &is_macho, &max_cid) != 0) {
            set_err(err_buf, err_cap, "failed to inspect %s", rel.UTF8String);
            return -1;
        }
        if (is_macho) {
            [relPathsOut addObject:rel];
            cryptidsOut[rel] = @(max_cid);
        }
    }
    return 0;
}

// Finds the nearest enclosing bundle directory (.appex / .framework) for a nested Mach-O
// relative to appDir, returning nil if the Mach-O belongs directly to appDir.
static NSString *nearest_nested_bundle_rel(NSString *relPath) {
    NSString *dir = [relPath stringByDeletingLastPathComponent];
    while (dir.length > 0 && ![dir isEqualToString:@"."]) {
        if ([dir hasSuffix:@".appex"] || [dir hasSuffix:@".framework"]) {
            return dir;
        }
        dir = [dir stringByDeletingLastPathComponent];
    }
    return nil;
}

int oneios_adhocsign_bundle(const char *app_path,
                            int strip_encrypted_plugins,
                            size_t *signed_count_out,
                            char *err_buf,
                            size_t err_cap) {
    if (!app_path || app_path[0] == '\0') {
        set_err(err_buf, err_cap, "empty app bundle path");
        return -1;
    }
    if (signed_count_out) {
        *signed_count_out = 0;
    }

    @autoreleasepool {
        NSString *appDir = [NSString stringWithUTF8String:app_path];
        NSFileManager *fm = [NSFileManager defaultManager];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:appDir isDirectory:&isDir] || !isDir) {
            set_err(err_buf, err_cap, "bundle directory not found: %s", app_path);
            return -1;
        }

        // Step 1: Read-only FairPlay cryptid inspection across the entire bundle.
        NSMutableArray<NSString *> *machos = [NSMutableArray array];
        NSMutableDictionary<NSString *, NSNumber *> *cryptids = [NSMutableDictionary dictionary];
        if (collect_bundle_machos(appDir, machos, cryptids, err_buf, err_cap) != 0) {
            return -1;
        }
        if (machos.count == 0) {
            set_err(err_buf, err_cap, "no Mach-O binaries found in %s", app_path);
            return -1;
        }

        NSMutableOrderedSet<NSString *> *encryptedPlugins = [NSMutableOrderedSet orderedSet];
        for (NSString *rel in machos) {
            uint32_t cid = [cryptids[rel] unsignedIntValue];
            if (cid == 0) {
                continue;
            }
            NSString *pluginRel = enclosing_plugin_dir(rel);
            if (pluginRel != nil) {
                [encryptedPlugins addObject:pluginRel];
            } else {
                set_err(err_buf,
                        err_cap,
                        "cannot sign FairPlay-encrypted binary %s (cryptid=%u); OneiOS does not decrypt DRM binaries",
                        rel.UTF8String,
                        cid);
                return -1;
            }
        }

        // Step 2: Handle encrypted PlugIns/*.appex (strip only when explicitly enabled).
        if (encryptedPlugins.count > 0) {
            if (!strip_encrypted_plugins) {
                NSArray<NSString *> *list = [encryptedPlugins array];
                set_err(err_buf,
                        err_cap,
                        "FairPlay-encrypted plugin(s) found (%s); pass --strip-encrypted-plugins to remove them",
                        [[list componentsJoinedByString:@", "] UTF8String]);
                return -1;
            }
            for (NSString *pluginRel in encryptedPlugins) {
                NSString *pluginAbs = [appDir stringByAppendingPathComponent:pluginRel];
                NSError *rmErr = nil;
                if (![fm removeItemAtPath:pluginAbs error:&rmErr]) {
                    set_err(err_buf,
                            err_cap,
                            "failed to strip encrypted plugin %s: %s",
                            pluginRel.UTF8String,
                            rmErr ? rmErr.localizedDescription.UTF8String : "unknown");
                    return -1;
                }
                log_line("oneios-ipa: stripped encrypted plugin %s", pluginRel.lastPathComponent.UTF8String);
            }
            // Re-scan after stripping encrypted plugins.
            [machos removeAllObjects];
            [cryptids removeAllObjects];
            if (collect_bundle_machos(appDir, machos, cryptids, err_buf, err_cap) != 0) {
                return -1;
            }
            if (machos.count == 0) {
                set_err(err_buf, err_cap, "no Mach-O binaries left in %s after stripping plugins", app_path);
                return -1;
            }
        }

        // Step 3: Sort bottom-up (deepest nested Frameworks/ and PlugIns/ first, main binary last).
        NSString *mainExecName = bundle_executable_name(appDir);
        [machos sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
            BOOL aMain = (mainExecName != nil && [a isEqualToString:mainExecName]);
            BOOL bMain = (mainExecName != nil && [b isEqualToString:mainExecName]);
            if (aMain != bMain) {
                return aMain ? NSOrderedDescending : NSOrderedAscending;
            }
            NSUInteger da = slash_depth(a);
            NSUInteger db = slash_depth(b);
            if (da != db) {
                return da > db ? NSOrderedAscending : NSOrderedDescending;
            }
            return [a compare:b];
        }];

        // Separate nested Mach-Os from top-level app Mach-Os so we update the main
        // _CodeSignature/CodeResources right before signing the main executable.
        NSMutableArray<NSString *> *nestedMachos = [NSMutableArray array];
        NSMutableArray<NSString *> *topMachos = [NSMutableArray array];
        for (NSString *rel in machos) {
            if (slash_depth(rel) > 0) {
                [nestedMachos addObject:rel];
            } else {
                [topMachos addObject:rel];
            }
        }

        hash_vec_t allCdhashes = {NULL, 0, 0};
        NSMutableSet<NSString *> *modifiedInApp = [NSMutableSet set];
        size_t signedCount = 0;

        // Track nested bundle directories whose CodeResources have already been updated.
        NSMutableSet<NSString *> *updatedNestedBundles = [NSMutableSet set];

        // Step 4: Sign nested Mach-Os bottom-up.
        for (NSString *rel in nestedMachos) {
            NSString *abs = [appDir stringByAppendingPathComponent:rel];
            NSString *nestedBundleRel = nearest_nested_bundle_rel(rel);

            uint8_t info_hash[ONEIOS_SHA256_LEN];
            uint8_t cr_hash[ONEIOS_SHA256_LEN];
            const uint8_t *info_ptr = NULL;
            const uint8_t *cr_ptr = NULL;

            if (nestedBundleRel != nil) {
                NSString *nestedBundleAbs = [appDir stringByAppendingPathComponent:nestedBundleRel];
                NSString *nestedExec = bundle_executable_name(nestedBundleAbs);
                NSString *nestedExecRel =
                    nestedExec ? [nestedBundleRel stringByAppendingPathComponent:nestedExec] : nil;
                if (nestedExecRel != nil && [rel isEqualToString:nestedExecRel]) {
                    // Update nested bundle's CodeResources if it has one.
                    if (![updatedNestedBundles containsObject:nestedBundleRel]) {
                        NSMutableSet<NSString *> *subMod = [NSMutableSet set];
                        NSString *prefix = [nestedBundleRel stringByAppendingString:@"/"];
                        for (NSString *m in modifiedInApp) {
                            if ([m hasPrefix:prefix]) {
                                [subMod addObject:[m substringFromIndex:prefix.length]];
                            }
                        }
                        int cr_rc = update_code_resources(nestedBundleAbs, subMod, err_buf, err_cap);
                        if (cr_rc < 0) {
                            free(allCdhashes.items);
                            return -1;
                        }
                        if (cr_rc == 1) {
                            NSString *nestedCrRel =
                                [nestedBundleRel stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
                            [modifiedInApp addObject:nestedCrRel];
                            NSString *nestedCrAbs = [appDir stringByAppendingPathComponent:nestedCrRel];
                            if (oneios_sha256_file([nestedCrAbs fileSystemRepresentation], cr_hash) == 0) {
                                cr_ptr = cr_hash;
                            }
                        }
                        [updatedNestedBundles addObject:nestedBundleRel];
                    }
                    NSString *nestedInfoAbs = [nestedBundleAbs stringByAppendingPathComponent:@"Info.plist"];
                    if (oneios_sha256_file([nestedInfoAbs fileSystemRepresentation], info_hash) == 0) {
                        info_ptr = info_hash;
                    }
                }
            }

            uint8_t slice_hashes[32][ONEIOS_CDHASH_LEN];
            size_t n_hashes = 0;
            if (oneios_macho_adhoc_sign_ex([abs fileSystemRepresentation],
                                           NULL,
                                           info_ptr,
                                           cr_ptr,
                                           slice_hashes,
                                           32U,
                                           &n_hashes) != 0 ||
                n_hashes == 0) {
                set_err(err_buf, err_cap, "failed to ad-hoc sign %s", rel.UTF8String);
                free(allCdhashes.items);
                return -1;
            }
            for (size_t i = 0; i < n_hashes; i++) {
                if (hash_vec_push(&allCdhashes, slice_hashes[i]) != 0) {
                    set_err(err_buf, err_cap, "out of memory collecting CDHashes");
                    free(allCdhashes.items);
                    return -1;
                }
            }
            [modifiedInApp addObject:rel];
            signedCount++;
        }

        // Step 5: Update main bundle _CodeSignature/CodeResources on a fresh vnode (if present).
        int main_cr_rc = update_code_resources(appDir, modifiedInApp, err_buf, err_cap);
        if (main_cr_rc < 0) {
            free(allCdhashes.items);
            return -1;
        }

        uint8_t main_info_hash[ONEIOS_SHA256_LEN];
        uint8_t main_cr_hash[ONEIOS_SHA256_LEN];
        const uint8_t *main_info_ptr = NULL;
        const uint8_t *main_cr_ptr = NULL;

        NSString *mainInfoAbs = [appDir stringByAppendingPathComponent:@"Info.plist"];
        if (oneios_sha256_file([mainInfoAbs fileSystemRepresentation], main_info_hash) == 0) {
            main_info_ptr = main_info_hash;
        }
        if (main_cr_rc == 1) {
            NSString *mainCrAbs = [appDir stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
            if (oneios_sha256_file([mainCrAbs fileSystemRepresentation], main_cr_hash) == 0) {
                main_cr_ptr = main_cr_hash;
            }
        }

        // Step 6: Sign top-level Mach-Os (main executable gets Info.plist + CodeResources slots).
        for (NSString *rel in topMachos) {
            NSString *abs = [appDir stringByAppendingPathComponent:rel];
            BOOL isMain = (mainExecName != nil && [rel isEqualToString:mainExecName]) ||
                          (mainExecName == nil && topMachos.count == 1);
            uint8_t slice_hashes[32][ONEIOS_CDHASH_LEN];
            size_t n_hashes = 0;
            if (oneios_macho_adhoc_sign_ex([abs fileSystemRepresentation],
                                           NULL,
                                           isMain ? main_info_ptr : NULL,
                                           isMain ? main_cr_ptr : NULL,
                                           slice_hashes,
                                           32U,
                                           &n_hashes) != 0 ||
                n_hashes == 0) {
                set_err(err_buf, err_cap, "failed to ad-hoc sign %s", rel.UTF8String);
                free(allCdhashes.items);
                return -1;
            }
            for (size_t i = 0; i < n_hashes; i++) {
                if (hash_vec_push(&allCdhashes, slice_hashes[i]) != 0) {
                    set_err(err_buf, err_cap, "out of memory collecting CDHashes");
                    free(allCdhashes.items);
                    return -1;
                }
            }
            signedCount++;
        }

        // Step 7: Persist CDHashes to user-trust.bin and load into kern.oneios_trust_load.
        size_t totalTrust = 0;
        int trc = oneios_trust_register_hashes(ONEIOS_USER_TRUST_FILE,
                                               (const uint8_t (*)[ONEIOS_CDHASH_LEN])allCdhashes.items,
                                               allCdhashes.count,
                                               &totalTrust,
                                               err_buf,
                                               err_cap);
        free(allCdhashes.items);
        if (trc != 0) {
            return -1;
        }

        if (signed_count_out) {
            *signed_count_out = signedCount;
        }
        log_line("oneios-ipa: signed %zu Mach-O(s) in %s (trust cache now %zu hashes)",
                 signedCount,
                 appDir.lastPathComponent.UTF8String,
                 totalTrust);
        return 0;
    }
}

static int hash_present_sorted(const uint8_t (*sorted)[ONEIOS_CDHASH_LEN],
                               size_t count,
                               const uint8_t needle[ONEIOS_CDHASH_LEN]) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int c = memcmp(sorted[mid], needle, ONEIOS_CDHASH_LEN);
        if (c == 0) {
            return 1;
        }
        if (c < 0) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return 0;
}

int oneios_trust_scan_bundle(const char *app_path,
                             size_t *added_count_out,
                             char *err_buf,
                             size_t err_cap) {
    if (added_count_out) {
        *added_count_out = 0;
    }
    if (!app_path || app_path[0] == '\0') {
        return 0;
    }
    @autoreleasepool {
        NSString *appDir = [NSString stringWithUTF8String:app_path];
        NSMutableArray<NSString *> *machos = [NSMutableArray array];
        NSMutableDictionary<NSString *, NSNumber *> *cryptids = [NSMutableDictionary dictionary];
        if (collect_bundle_machos(appDir, machos, cryptids, err_buf, err_cap) != 0) {
            return -1;
        }
        if (machos.count == 0) {
            return 0;
        }

        hash_vec_t found = {NULL, 0, 0};
        for (NSString *rel in machos) {
            if ([cryptids[rel] unsignedIntValue] != 0) {
                continue;
            }
            NSString *abs = [appDir stringByAppendingPathComponent:rel];
            uint8_t slice_hashes[32][ONEIOS_CDHASH_LEN];
            size_t n = 0;
            if (oneios_macho_get_cdhashes([abs fileSystemRepresentation], slice_hashes, 32U, &n) == 0) {
                for (size_t i = 0; i < n; i++) {
                    if (hash_vec_push(&found, slice_hashes[i]) != 0) {
                        free(found.items);
                        return -1;
                    }
                }
            }
        }
        if (found.count == 0) {
            free(found.items);
            return 0;
        }

        pthread_mutex_lock(&g_trust_mutex);
        uint8_t (*existing)[ONEIOS_CDHASH_LEN] = NULL;
        size_t existing_count = 0;
        if (oneios_trustfile_merge_and_read(ONEIOS_USER_TRUST_FILE, NULL, 0, &existing, &existing_count) != 0) {
            pthread_mutex_unlock(&g_trust_mutex);
            free(found.items);
            return -1;
        }

        hash_vec_t missing = {NULL, 0, 0};
        for (size_t i = 0; i < found.count; i++) {
            if (!hash_present_sorted((const uint8_t (*)[ONEIOS_CDHASH_LEN])existing, existing_count, found.items[i])) {
                if (hash_vec_push(&missing, found.items[i]) != 0) {
                    free(existing);
                    free(missing.items);
                    free(found.items);
                    pthread_mutex_unlock(&g_trust_mutex);
                    return -1;
                }
            }
        }
        free(existing);
        free(found.items);

        int rc = 0;
        if (missing.count > 0) {
            uint8_t (*merged)[ONEIOS_CDHASH_LEN] = NULL;
            size_t merged_count = 0;
            if (oneios_trustfile_merge_and_read(ONEIOS_USER_TRUST_FILE,
                                                (const uint8_t (*)[ONEIOS_CDHASH_LEN])missing.items,
                                                missing.count,
                                                &merged,
                                                &merged_count) != 0) {
                rc = -1;
                set_err(err_buf, err_cap, "failed updating %s", ONEIOS_USER_TRUST_FILE);
            } else {
                rc = load_trustcache_sysctl((const uint8_t (*)[ONEIOS_CDHASH_LEN])merged, merged_count, err_buf, err_cap);
                free(merged);
            }
        }
        size_t added = missing.count;
        free(missing.items);
        pthread_mutex_unlock(&g_trust_mutex);

        if (rc == 0 && added_count_out) {
            *added_count_out = added;
        }
        return rc;
    }
}
