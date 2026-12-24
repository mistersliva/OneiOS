// SPDX-License-Identifier: BSD-2-Clause-Patent
// oneios-ipa: native on-device iOS 27 IPA extractor, ad-hoc Mach-O/bundle signer,
// LSApplicationWorkspace installer, and dynamic TrustCache daemon + HTTP server.

#import <Foundation/Foundation.h>

#include "oneios_adhocsign.h"
#include "oneios_codesign_core.h"
#include "oneios_ipainstall.h"
#include "oneios_mzauth.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <zlib.h>

// ---------------------------------------------------------------------------
// Jetsam memory limit raise (192 MB)
// ---------------------------------------------------------------------------

#define ONEIOS_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES 7U
#define ONEIOS_JETSAM_LIMIT_MB 192

typedef struct {
    int32_t memlimit_active;
    uint32_t memlimit_active_attr;
    int32_t memlimit_inactive;
    uint32_t memlimit_inactive_attr;
} oneios_memlimit_props_t;

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t buffersize);

static void raise_jetsam_limit(void) {
    oneios_memlimit_props_t props;
    props.memlimit_active = ONEIOS_JETSAM_LIMIT_MB;
    props.memlimit_active_attr = 0U;
    props.memlimit_inactive = ONEIOS_JETSAM_LIMIT_MB;
    props.memlimit_inactive_attr = 0U;
    (void)memorystatus_control(ONEIOS_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES,
                               (int32_t)getpid(),
                               0U,
                               &props,
                               sizeof(props));
}

// ---------------------------------------------------------------------------
// Logging (stderr + best-effort /dev/console mirror)
// ---------------------------------------------------------------------------

static void __attribute__((format(printf, 1, 2))) log_msg(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2U, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    size_t len = (size_t)n;
    if (len > sizeof(buf) - 2U) {
        len = sizeof(buf) - 2U;
    }
    buf[len++] = '\n';
    buf[len] = '\0';

    (void)fwrite(buf, 1, len, stderr);
    fflush(stderr);

    static int console_failed = 0;
    if (!console_failed) {
        int cfd = open("/dev/console", O_WRONLY | O_NOCTTY | O_NONBLOCK);
        if (cfd >= 0) {
            (void)write(cfd, buf, len);
            close(cfd);
        } else if (errno == EACCES || errno == EPERM) {
            console_failed = 1;
        }
    }
}

static void __attribute__((format(printf, 3, 4))) set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

// ---------------------------------------------------------------------------
// Low-level I/O and filesystem helpers
// ---------------------------------------------------------------------------

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static int pread_exact(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, buf + done, len - done, off + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, buf + done, len - done);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int mkdir_p(const char *path, mode_t mode) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, path, len + 1U);
    while (len > 1U && tmp[len - 1U] == '/') {
        tmp[--len] = '\0';
    }
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            /* On a sealed APFS root volume, mkdir("/private") returns EROFS even though
             * /private already exists; check stat() before calling mkdir(). */
            if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
                if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                    return -1;
                }
            }
            *p = '/';
        }
    }
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
            return -1;
        }
    }
    return 0;
}

static void remove_tree(const char *path) {
    if (!path || path[0] == '\0') {
        return;
    }
    @autoreleasepool {
        NSString *ns = [NSString stringWithUTF8String:path];
        if (ns) {
            [[NSFileManager defaultManager] removeItemAtPath:ns error:nil];
        }
    }
}

// ---------------------------------------------------------------------------
// Flat-memory native zlib ZIP / IPA extractor
// ---------------------------------------------------------------------------

#define ZIP_CHUNK_SIZE 65536U
#define ZIP_MAX_SYMLINK 4096U
#define ZIP_SIG_LOCAL 0x04034B50U
#define ZIP_SIG_CD 0x02014B50U
#define ZIP_SIG_EOCD 0x06054B50U
#define ZIP_SIG_ZIP64_LOC 0x07064B50U
#define ZIP_SIG_ZIP64_EOCD 0x06064B50U

static int is_safe_zip_path(const char *name, size_t len) {
    if (len == 0 || len >= PATH_MAX - 64U) {
        return 0;
    }
    if (name[0] == '/' || name[0] == '\\') {
        return 0;
    }
    size_t comp_start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && (name[i] == '\0' || name[i] == '\\')) {
            return 0;
        }
        if (i == len || name[i] == '/') {
            size_t clen = i - comp_start;
            if (clen == 2U && name[comp_start] == '.' && name[comp_start + 1U] == '.') {
                return 0;
            }
            comp_start = i + 1U;
        }
    }
    return 1;
}

// Verifies that a symlink at rel_link_path pointing to target stays inside the extraction root.
static int is_safe_symlink_target(const char *rel_link_path, const char *target) {
    if (!target || target[0] == '\0' || target[0] == '/') {
        return 0;
    }
    // Count directory depth of rel_link_path.
    int depth = 0;
    const char *p = rel_link_path;
    const char *last_slash = strrchr(rel_link_path, '/');
    if (last_slash) {
        while (p < last_slash) {
            while (p < last_slash && *p == '/') {
                p++;
            }
            const char *s = p;
            while (p < last_slash && *p != '/') {
                p++;
            }
            size_t clen = (size_t)(p - s);
            if (clen > 0 && !(clen == 1U && s[0] == '.')) {
                depth++;
            }
        }
    }
    const char *q = target;
    while (*q) {
        while (*q == '/') {
            q++;
        }
        const char *s = q;
        while (*q && *q != '/') {
            q++;
        }
        size_t clen = (size_t)(q - s);
        if (clen == 0 || (clen == 1U && s[0] == '.')) {
            continue;
        }
        if (clen == 2U && s[0] == '.' && s[1] == '.') {
            depth--;
            if (depth < 0) {
                return 0;
            }
        } else {
            depth++;
        }
    }
    return 1;
}

static int inflate_zip_entry_to_fd(int zip_fd,
                                   off_t data_off,
                                   uint64_t comp_size,
                                   uint64_t uncomp_size,
                                   uint16_t method,
                                   uint32_t expected_crc,
                                   int out_fd,
                                   uint8_t *in_buf,
                                   uint8_t *out_buf,
                                   char *err_buf,
                                   size_t err_cap) {
    uLong crc = crc32(0L, Z_NULL, 0);
    uint64_t total_out = 0;

    if (method == 0U) {
        // STORED
        uint64_t rem = comp_size;
        off_t cur = data_off;
        while (rem > 0) {
            size_t chunk = rem > ZIP_CHUNK_SIZE ? ZIP_CHUNK_SIZE : (size_t)rem;
            if (pread_exact(zip_fd, in_buf, chunk, cur) != 0) {
                set_err(err_buf, err_cap, "unexpected EOF reading stored ZIP entry");
                return -1;
            }
            crc = crc32(crc, in_buf, (uInt)chunk);
            if (write_all(out_fd, in_buf, chunk) != 0) {
                set_err(err_buf, err_cap, "write failed extracting stored ZIP entry: %s", strerror(errno));
                return -1;
            }
            cur += (off_t)chunk;
            rem -= chunk;
            total_out += chunk;
        }
    } else if (method == 8U) {
        // DEFLATED (raw deflate: -MAX_WBITS)
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
            set_err(err_buf, err_cap, "inflateInit2 failed");
            return -1;
        }
        uint64_t rem = comp_size;
        off_t cur = data_off;
        int done = 0;
        while (!done) {
            if (zs.avail_in == 0 && rem > 0) {
                size_t chunk = rem > ZIP_CHUNK_SIZE ? ZIP_CHUNK_SIZE : (size_t)rem;
                if (pread_exact(zip_fd, in_buf, chunk, cur) != 0) {
                    inflateEnd(&zs);
                    set_err(err_buf, err_cap, "unexpected EOF reading deflated ZIP entry");
                    return -1;
                }
                cur += (off_t)chunk;
                rem -= chunk;
                zs.next_in = in_buf;
                zs.avail_in = (uInt)chunk;
            }
            int flush = (rem == 0) ? Z_SYNC_FLUSH : Z_NO_FLUSH;
            for (;;) {
                zs.next_out = out_buf;
                zs.avail_out = (uInt)ZIP_CHUNK_SIZE;
                uInt before_in = zs.avail_in;
                int zrc = inflate(&zs, flush);
                size_t produced = ZIP_CHUNK_SIZE - (size_t)zs.avail_out;
                if (produced > 0) {
                    crc = crc32(crc, out_buf, (uInt)produced);
                    total_out += produced;
                    if (write_all(out_fd, out_buf, produced) != 0) {
                        inflateEnd(&zs);
                        set_err(err_buf, err_cap, "write failed inflating ZIP entry: %s", strerror(errno));
                        return -1;
                    }
                }
                if (zrc == Z_STREAM_END) {
                    done = 1;
                    break;
                }
                if (zrc == Z_BUF_ERROR) {
                    // Normal when an input chunk filled out_buf or input was consumed cleanly.
                    if (zs.avail_out == 0) {
                        continue;
                    }
                    if (zs.avail_in == 0 && rem > 0) {
                        break;
                    }
                    if (produced > 0 || zs.avail_in != before_in) {
                        continue;
                    }
                    inflateEnd(&zs);
                    set_err(err_buf, err_cap, "truncated deflate stream (Z_BUF_ERROR)");
                    return -1;
                }
                if (zrc != Z_OK) {
                    inflateEnd(&zs);
                    set_err(err_buf, err_cap, "zlib inflate error (%d)", zrc);
                    return -1;
                }
                if (zs.avail_out > 0 && zs.avail_in == 0) {
                    if (rem == 0) {
                        // Feed one more Z_FINISH pass if stream end wasn't reached yet.
                        flush = Z_FINISH;
                        continue;
                    }
                    break;
                }
            }
        }
        inflateEnd(&zs);
    } else {
        set_err(err_buf, err_cap, "unsupported ZIP compression method %u", (unsigned)method);
        return -1;
    }

    if (total_out != uncomp_size) {
        set_err(err_buf,
                err_cap,
                "ZIP entry size mismatch (got %llu, expected %llu)",
                (unsigned long long)total_out,
                (unsigned long long)uncomp_size);
        return -1;
    }
    if ((uint32_t)crc != expected_crc) {
        set_err(err_buf,
                err_cap,
                "ZIP entry CRC32 mismatch (got 0x%08x, expected 0x%08x)",
                (unsigned)(uint32_t)crc,
                (unsigned)expected_crc);
        return -1;
    }
    return 0;
}

static int inflate_zip_entry_to_buf(int zip_fd,
                                    off_t data_off,
                                    uint64_t comp_size,
                                    uint64_t uncomp_size,
                                    uint16_t method,
                                    uint8_t *dest,
                                    size_t dest_cap,
                                    char *err_buf,
                                    size_t err_cap) {
    if (uncomp_size >= dest_cap || comp_size > 65536ULL) {
        set_err(err_buf, err_cap, "symlink target too long (%llu bytes)", (unsigned long long)uncomp_size);
        return -1;
    }
    if (method == 0U) {
        if (comp_size != uncomp_size || pread_exact(zip_fd, dest, (size_t)uncomp_size, data_off) != 0) {
            set_err(err_buf, err_cap, "failed reading stored symlink");
            return -1;
        }
        dest[uncomp_size] = '\0';
        return 0;
    }
    if (method == 8U) {
        uint8_t *in_buf = (uint8_t *)malloc(comp_size > 0 ? (size_t)comp_size : 1U);
        if (!in_buf) {
            set_err(err_buf, err_cap, "out of memory reading symlink");
            return -1;
        }
        if (comp_size > 0 && pread_exact(zip_fd, in_buf, (size_t)comp_size, data_off) != 0) {
            free(in_buf);
            set_err(err_buf, err_cap, "failed reading deflated symlink");
            return -1;
        }
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
            free(in_buf);
            set_err(err_buf, err_cap, "inflateInit2 failed for symlink");
            return -1;
        }
        zs.next_in = in_buf;
        zs.avail_in = (uInt)comp_size;
        zs.next_out = dest;
        zs.avail_out = (uInt)uncomp_size;
        int zrc = inflate(&zs, Z_FINISH);
        size_t out_n = (size_t)uncomp_size - (size_t)zs.avail_out;
        inflateEnd(&zs);
        free(in_buf);
        if ((zrc != Z_STREAM_END && zrc != Z_OK) || out_n != (size_t)uncomp_size) {
            set_err(err_buf, err_cap, "failed inflating symlink target (zrc=%d)", zrc);
            return -1;
        }
        dest[uncomp_size] = '\0';
        return 0;
    }
    set_err(err_buf, err_cap, "unsupported symlink compression method %u", (unsigned)method);
    return -1;
}

static int parse_zip64_extra(const uint8_t *extra,
                             size_t extra_len,
                             uint64_t *uncomp_size,
                             uint64_t *comp_size,
                             uint64_t *lh_off) {
    size_t pos = 0;
    while (pos + 4U <= extra_len) {
        uint16_t hid = rd_le16(extra + pos);
        uint16_t dsz = rd_le16(extra + pos + 2U);
        pos += 4U;
        if (pos + dsz > extra_len) {
            break;
        }
        if (hid == 0x0001U) {
            size_t cur = pos;
            if (*uncomp_size == 0xFFFFFFFFULL && cur + 8U <= pos + dsz) {
                *uncomp_size = rd_le64(extra + cur);
                cur += 8U;
            }
            if (*comp_size == 0xFFFFFFFFULL && cur + 8U <= pos + dsz) {
                *comp_size = rd_le64(extra + cur);
                cur += 8U;
            }
            if (*lh_off == 0xFFFFFFFFULL && cur + 8U <= pos + dsz) {
                *lh_off = rd_le64(extra + cur);
            }
            return 0;
        }
        pos += dsz;
    }
    return 0;
}

static int extract_ipa_zip(const char *ipa_path, const char *dest_dir, char *err_buf, size_t err_cap) {
    int fd = open(ipa_path, O_RDONLY);
    if (fd < 0) {
        set_err(err_buf, err_cap, "cannot open IPA %s: %s", ipa_path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22) {
        close(fd);
        set_err(err_buf, err_cap, "invalid IPA file %s", ipa_path);
        return -1;
    }
    uint64_t file_size = (uint64_t)st.st_size;

    // Locate End of Central Directory (EOCD).
    size_t tail_len = file_size > (65536ULL + 22ULL) ? (65536U + 22U) : (size_t)file_size;
    uint8_t *tail = (uint8_t *)malloc(tail_len);
    if (!tail) {
        close(fd);
        set_err(err_buf, err_cap, "out of memory reading ZIP EOCD");
        return -1;
    }
    uint64_t tail_off = file_size - tail_len;
    if (pread_exact(fd, tail, tail_len, (off_t)tail_off) != 0) {
        free(tail);
        close(fd);
        set_err(err_buf, err_cap, "failed reading ZIP EOCD");
        return -1;
    }

    ssize_t eocd_pos = -1;
    for (ssize_t i = (ssize_t)tail_len - 22; i >= 0; i--) {
        if (rd_le32(tail + i) == ZIP_SIG_EOCD) {
            uint16_t comment_len = rd_le16(tail + i + 20);
            if ((size_t)i + 22U + comment_len == tail_len) {
                eocd_pos = i;
                break;
            }
        }
    }
    if (eocd_pos < 0) {
        free(tail);
        close(fd);
        set_err(err_buf, err_cap, "not a valid ZIP/IPA archive (EOCD not found)");
        return -1;
    }

    uint64_t cd_entries = rd_le16(tail + eocd_pos + 10);
    uint64_t cd_size = rd_le32(tail + eocd_pos + 12);
    uint64_t cd_off = rd_le32(tail + eocd_pos + 16);
    uint64_t eocd_abs = tail_off + (uint64_t)eocd_pos;
    free(tail);

    // Handle ZIP64 EOCD if needed.
    if (cd_entries == 0xFFFFU || cd_size == 0xFFFFFFFFU || cd_off == 0xFFFFFFFFU) {
        if (eocd_abs >= 20ULL) {
            uint8_t loc[20];
            if (pread_exact(fd, loc, sizeof(loc), (off_t)(eocd_abs - 20ULL)) == 0 &&
                rd_le32(loc) == ZIP_SIG_ZIP64_LOC) {
                uint64_t z64_off = rd_le64(loc + 8);
                uint8_t z64[56];
                if (z64_off + sizeof(z64) <= file_size &&
                    pread_exact(fd, z64, sizeof(z64), (off_t)z64_off) == 0 &&
                    rd_le32(z64) == ZIP_SIG_ZIP64_EOCD) {
                    cd_entries = rd_le64(z64 + 32);
                    cd_size = rd_le64(z64 + 40);
                    cd_off = rd_le64(z64 + 48);
                }
            }
        }
    }

    if (cd_off > file_size || cd_size > file_size - cd_off) {
        close(fd);
        set_err(err_buf, err_cap, "corrupt ZIP central directory bounds");
        return -1;
    }

    uint8_t *in_buf = (uint8_t *)malloc(ZIP_CHUNK_SIZE);
    uint8_t *out_buf = (uint8_t *)malloc(ZIP_CHUNK_SIZE);
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        close(fd);
        set_err(err_buf, err_cap, "out of memory allocating ZIP buffers");
        return -1;
    }

    uint64_t cd_cur = cd_off;
    uint64_t cd_end = cd_off + cd_size;
    int rc = 0;

    for (uint64_t idx = 0; idx < cd_entries && cd_cur < cd_end; idx++) {
        uint8_t cdh[46];
        if (cd_cur + sizeof(cdh) > cd_end || pread_exact(fd, cdh, sizeof(cdh), (off_t)cd_cur) != 0) {
            set_err(err_buf, err_cap, "truncated ZIP central directory header");
            rc = -1;
            break;
        }
        if (rd_le32(cdh) != ZIP_SIG_CD) {
            set_err(err_buf, err_cap, "invalid ZIP central directory signature");
            rc = -1;
            break;
        }

        uint16_t ver_made = rd_le16(cdh + 4);
        uint16_t method = rd_le16(cdh + 10);
        uint32_t expected_crc = rd_le32(cdh + 16);
        uint64_t comp_size = rd_le32(cdh + 20);
        uint64_t uncomp_size = rd_le32(cdh + 24);
        uint16_t name_len = rd_le16(cdh + 28);
        uint16_t extra_len = rd_le16(cdh + 30);
        uint16_t comment_len = rd_le16(cdh + 32);
        uint32_t ext_attr = rd_le32(cdh + 38);
        uint64_t lh_off = rd_le32(cdh + 42);

        uint64_t next_cd = cd_cur + 46ULL + name_len + extra_len + comment_len;
        if (next_cd > cd_end) {
            set_err(err_buf, err_cap, "ZIP central directory entry extends past end");
            rc = -1;
            break;
        }

        char name[PATH_MAX];
        if (name_len == 0 || name_len >= sizeof(name)) {
            set_err(err_buf, err_cap, "ZIP entry name length invalid (%u)", (unsigned)name_len);
            rc = -1;
            break;
        }
        if (pread_exact(fd, (uint8_t *)name, name_len, (off_t)(cd_cur + 46ULL)) != 0) {
            set_err(err_buf, err_cap, "failed reading ZIP entry name");
            rc = -1;
            break;
        }
        name[name_len] = '\0';

        if (!is_safe_zip_path(name, name_len)) {
            set_err(err_buf, err_cap, "rejected unsafe ZIP path: %s", name);
            rc = -1;
            break;
        }

        if (extra_len > 0 && (comp_size == 0xFFFFFFFFULL || uncomp_size == 0xFFFFFFFFULL || lh_off == 0xFFFFFFFFULL)) {
            uint8_t *extra = (uint8_t *)malloc(extra_len);
            if (!extra) {
                set_err(err_buf, err_cap, "out of memory reading ZIP64 extra");
                rc = -1;
                break;
            }
            if (pread_exact(fd, extra, extra_len, (off_t)(cd_cur + 46ULL + name_len)) == 0) {
                parse_zip64_extra(extra, extra_len, &uncomp_size, &comp_size, &lh_off);
            }
            free(extra);
        }

        cd_cur = next_cd;

        // Build full destination path.
        char dest_path[PATH_MAX];
        int pn = snprintf(dest_path, sizeof(dest_path), "%s/%s", dest_dir, name);
        if (pn <= 0 || (size_t)pn >= sizeof(dest_path)) {
            set_err(err_buf, err_cap, "extracted path too long: %s", name);
            rc = -1;
            break;
        }

        uint16_t unix_mode = ((ver_made >> 8) == 3U) ? (uint16_t)((ext_attr >> 16) & 0xFFFFU) : 0U;
        int is_dir = (name[name_len - 1U] == '/') || ((unix_mode & S_IFMT) == S_IFDIR);
        int is_link = ((unix_mode & S_IFMT) == S_IFLNK);

        if (is_dir) {
            if (mkdir_p(dest_path, 0755) != 0) {
                set_err(err_buf, err_cap, "mkdir failed for %s: %s", name, strerror(errno));
                rc = -1;
                break;
            }
            continue;
        }

        // Ensure parent directory exists.
        char parent[PATH_MAX];
        snprintf(parent, sizeof(parent), "%s", dest_path);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            if (mkdir_p(parent, 0755) != 0) {
                set_err(err_buf, err_cap, "mkdir parent failed for %s: %s", name, strerror(errno));
                rc = -1;
                break;
            }
        }

        // Read local file header to locate payload bytes.
        uint8_t lfh[30];
        if (lh_off + sizeof(lfh) > file_size || pread_exact(fd, lfh, sizeof(lfh), (off_t)lh_off) != 0 ||
            rd_le32(lfh) != ZIP_SIG_LOCAL) {
            set_err(err_buf, err_cap, "invalid ZIP local header for %s", name);
            rc = -1;
            break;
        }
        uint16_t lfh_nlen = rd_le16(lfh + 26);
        uint16_t lfh_elen = rd_le16(lfh + 28);
        uint64_t data_off = lh_off + 30ULL + lfh_nlen + lfh_elen;
        if (data_off > file_size || comp_size > file_size - data_off) {
            set_err(err_buf, err_cap, "ZIP entry payload out of bounds for %s", name);
            rc = -1;
            break;
        }

        if (is_link) {
            uint8_t target[ZIP_MAX_SYMLINK];
            if (inflate_zip_entry_to_buf(fd,
                                         (off_t)data_off,
                                         comp_size,
                                         uncomp_size,
                                         method,
                                         target,
                                         sizeof(target),
                                         err_buf,
                                         err_cap) != 0) {
                rc = -1;
                break;
            }
            if (!is_safe_symlink_target(name, (const char *)target)) {
                set_err(err_buf, err_cap, "rejected unsafe symlink %s -> %s", name, (const char *)target);
                rc = -1;
                break;
            }
            unlink(dest_path);
            if (symlink((const char *)target, dest_path) != 0) {
                set_err(err_buf, err_cap, "symlink(%s) failed: %s", name, strerror(errno));
                rc = -1;
                break;
            }
            continue;
        }

        mode_t fmode = (unix_mode & 0777U) ? (mode_t)(unix_mode & 0777U) : (mode_t)0644;
        fmode |= 0444;
        if (fmode & 0100) {
            fmode |= 0111;
        }
        unlink(dest_path);
        int out_fd = open(dest_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, fmode);
        if (out_fd < 0) {
            set_err(err_buf, err_cap, "cannot create %s: %s", name, strerror(errno));
            rc = -1;
            break;
        }
        (void)fchmod(out_fd, fmode);
        int erc = inflate_zip_entry_to_fd(fd,
                                          (off_t)data_off,
                                          comp_size,
                                          uncomp_size,
                                          method,
                                          expected_crc,
                                          out_fd,
                                          in_buf,
                                          out_buf,
                                          err_buf,
                                          err_cap);
        (void)fchmod(out_fd, fmode);
        close(out_fd);
        if (erc != 0) {
            rc = -1;
            break;
        }
    }

    free(in_buf);
    free(out_buf);
    close(fd);
    return rc;
}

// ---------------------------------------------------------------------------
// IPA install pipeline
// ---------------------------------------------------------------------------

static int find_payload_app(const char *stage_dir, char *app_out, size_t app_cap, char *err_buf, size_t err_cap) {
    char payload_dir[PATH_MAX];
    snprintf(payload_dir, sizeof(payload_dir), "%s/Payload", stage_dir);
    DIR *d = opendir(payload_dir);
    if (!d) {
        set_err(err_buf, err_cap, "IPA missing Payload/ directory");
        return -1;
    }
    int found = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n > 4U && strcmp(e->d_name + n - 4U, ".app") == 0) {
            int wn = snprintf(app_out, app_cap, "%s/%s", payload_dir, e->d_name);
            if (wn > 0 && (size_t)wn < app_cap) {
                found = 1;
                break;
            }
        }
    }
    closedir(d);
    if (!found) {
        set_err(err_buf, err_cap, "no Payload/*.app directory found in IPA");
        return -1;
    }
    return 0;
}

/* Drop UISupportedDevices from every Info.plist in the bundle (app, .appex, frameworks), keeping
 * each plist's format. App Store-thinned IPAs list only one device group there (e.g. iPhone10,1 ...
 * iPhone14,6); the guest is iPhone18,2, so installd refuses them with MIInstallerErrorDomain 86 and
 * leaves a placeholder ("Unable to Install"). Runs before signing: the signature hashes Info.plist.
 * Returns how many plists changed, or -1 if one could not be rewritten. */
static int strip_device_restrictions(const char *app_path, char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSString *root = [NSString stringWithUTF8String:app_path];
        NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:root];
        int changed = 0;
        for (NSString *rel in en) {
            if (![rel.lastPathComponent isEqualToString:@"Info.plist"]) {
                continue;
            }
            NSString *path = [root stringByAppendingPathComponent:rel];
            NSData *data = [NSData dataWithContentsOfFile:path];
            if (!data) {
                continue;
            }
            NSPropertyListFormat fmt = NSPropertyListBinaryFormat_v1_0;
            id plist = [NSPropertyListSerialization propertyListWithData:data
                                                                 options:NSPropertyListMutableContainers
                                                                  format:&fmt
                                                                   error:NULL];
            if (![plist isKindOfClass:[NSMutableDictionary class]] || plist[@"UISupportedDevices"] == nil) {
                continue;
            }
            [plist removeObjectForKey:@"UISupportedDevices"];
            NSData *out = [NSPropertyListSerialization dataWithPropertyList:plist format:fmt options:0 error:NULL];
            if (!out || ![out writeToFile:path atomically:YES]) {
                set_err(err_buf, err_cap, "could not rewrite %s without UISupportedDevices", path.UTF8String);
                return -1;
            }
            (void)chmod(path.fileSystemRepresentation, 0644);
            changed++;
        }
        return changed;
    }
}

static int install_ipa_pipeline(const char *ipa_path,
                                int strip_encrypted_plugins,
                                size_t *signed_out,
                                char *err_buf,
                                size_t err_cap) {
    if (signed_out) {
        *signed_out = 0;
    }
    mkdir_p("/private/var/tmp", 01777);
    char stage_tmpl[] = "/private/var/tmp/oneios-ipa-stage-XXXXXX";
    char *stage_dir = mkdtemp(stage_tmpl);
    if (!stage_dir) {
        set_err(err_buf, err_cap, "mkdtemp failed: %s", strerror(errno));
        return -1;
    }
    /* installd runs as _installd/mobile (non-root) and must traverse stage_dir. */
    (void)chmod(stage_dir, 0755);

    int rc = -1;
    char app_path[PATH_MAX];
    char meta_path[PATH_MAX];
    const char *meta_arg = NULL;
    size_t signed_count = 0;

    if (extract_ipa_zip(ipa_path, stage_dir, err_buf, err_cap) != 0) {
        goto cleanup;
    }
    if (find_payload_app(stage_dir, app_path, sizeof(app_path), err_buf, err_cap) != 0) {
        goto cleanup;
    }
    int unrestricted = strip_device_restrictions(app_path, err_buf, err_cap);
    if (unrestricted < 0) {
        goto cleanup;
    }
    if (unrestricted > 0) {
        log_msg("oneios-ipa: removed UISupportedDevices from %d Info.plist(s) in %s", unrestricted, app_path);
    }
    if (oneios_adhocsign_bundle(app_path, strip_encrypted_plugins, &signed_count, err_buf, err_cap) != 0) {
        goto cleanup;
    }

    snprintf(meta_path, sizeof(meta_path), "%s/iTunesMetadata.plist", stage_dir);
    if (access(meta_path, R_OK) == 0) {
        meta_arg = meta_path;
    }
    if (oneios_ipainstall_app(app_path, meta_arg, err_buf, err_cap) != 0) {
        log_msg("oneios-ipa: install of %s refused: %s", app_path, err_buf);
        goto cleanup;
    }

    if (signed_out) {
        *signed_out = signed_count;
    }
    log_msg("oneios-ipa: installed %s (%zu Mach-O(s) signed)", app_path, signed_count);
    rc = 0;

cleanup:
    remove_tree(stage_dir);
    return rc;
}

// ---------------------------------------------------------------------------
// Background kqueue watcher on /private/var/containers/Bundle/Application
// ---------------------------------------------------------------------------

#define BUNDLE_APPS_DIR "/private/var/containers/Bundle/Application"

static volatile sig_atomic_t g_stop = 0;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void scan_installed_user_bundles(void) {
    DIR *top = opendir(BUNDLE_APPS_DIR);
    if (!top) {
        return;
    }
    size_t total_added = 0;
    struct dirent *e;
    while (!g_stop && (e = readdir(top)) != NULL) {
        if (e->d_name[0] == '.') {
            continue;
        }
        char uuid_dir[PATH_MAX];
        int n = snprintf(uuid_dir, sizeof(uuid_dir), "%s/%s", BUNDLE_APPS_DIR, e->d_name);
        if (n <= 0 || (size_t)n >= sizeof(uuid_dir)) {
            continue;
        }
        DIR *sub = opendir(uuid_dir);
        if (!sub) {
            continue;
        }
        struct dirent *se;
        while (!g_stop && (se = readdir(sub)) != NULL) {
            size_t slen = strlen(se->d_name);
            if (slen > 4U && strcmp(se->d_name + slen - 4U, ".app") == 0) {
                char app_dir[PATH_MAX];
                int an = snprintf(app_dir, sizeof(app_dir), "%s/%s", uuid_dir, se->d_name);
                if (an > 0 && (size_t)an < sizeof(app_dir)) {
                    size_t added = 0;
                    char err[256];
                    if (oneios_trust_scan_bundle(app_dir, &added, err, sizeof(err)) == 0) {
                        total_added += added;
                    }
                }
            }
        }
        closedir(sub);
    }
    closedir(top);
    if (total_added > 0) {
        log_msg("oneios-ipa: watch registered %zu new CDHash(es) from %s", total_added, BUNDLE_APPS_DIR);
    }
}

static void *kqueue_watch_thread(void *arg) {
    (void)arg;
    int kq = kqueue();
    if (kq < 0) {
        log_msg("oneios-ipa: kqueue() failed: %s", strerror(errno));
        return NULL;
    }

    int dir_fd = -1;
    int debounce_armed = 0;

    while (!g_stop) {
        if (dir_fd < 0) {
            dir_fd = open(BUNDLE_APPS_DIR, O_EVTONLY | O_DIRECTORY);
            if (dir_fd >= 0) {
                struct kevent ev;
                EV_SET(&ev,
                       (uintptr_t)dir_fd,
                       EVFILT_VNODE,
                       EV_ADD | EV_CLEAR,
                       NOTE_WRITE | NOTE_EXTEND | NOTE_RENAME | NOTE_LINK | NOTE_DELETE | NOTE_REVOKE,
                       0,
                       NULL);
                (void)kevent(kq, &ev, 1, NULL, 0, NULL);
                scan_installed_user_bundles();
            } else {
                // Wait 5 s via EVFILT_TIMER (event-driven, zero polling loop) until dir appears.
                struct kevent tev, out;
                EV_SET(&tev, 1U, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 5000, NULL);
                struct timespec ts = {5, 0};
                (void)kevent(kq, &tev, 1, &out, 1, &ts);
                continue;
            }
        }

        struct kevent evs[4];
        struct timespec ts = {1, 0};
        int n = kevent(kq, NULL, 0, evs, 4, &ts);
        if (n <= 0) {
            continue;
        }
        for (int i = 0; i < n; i++) {
            if (evs[i].filter == EVFILT_VNODE) {
                if (evs[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) {
                    close(dir_fd);
                    dir_fd = -1;
                    debounce_armed = 0;
                    break;
                }
                if (!debounce_armed) {
                    struct kevent tev;
                    EV_SET(&tev, 2U, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 1000, NULL);
                    (void)kevent(kq, &tev, 1, NULL, 0, NULL);
                    debounce_armed = 1;
                }
            } else if (evs[i].filter == EVFILT_TIMER && evs[i].ident == 2U) {
                debounce_armed = 0;
                scan_installed_user_bundles();
            }
        }
    }

    if (dir_fd >= 0) {
        close(dir_fd);
    }
    close(kq);
    return NULL;
}

// ---------------------------------------------------------------------------
// Lightweight POSIX TCP HTTP server (watch --port 8098)
// ---------------------------------------------------------------------------

#define HTTP_MAX_HEADER 16384U
#define HTTP_MAX_UPLOAD (2ULL * 1024ULL * 1024ULL * 1024ULL)

static void send_http_response(int cfd,
                               int status,
                               const char *reason,
                               const char *content_type,
                               const char *body,
                               size_t body_len) {
    char hdr[512];
    int hlen = snprintf(hdr,
                        sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        status,
                        reason,
                        content_type,
                        body_len);
    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        (void)write_all(cfd, (const uint8_t *)hdr, (size_t)hlen);
    }
    if (body && body_len > 0) {
        (void)write_all(cfd, (const uint8_t *)body, body_len);
    }
}

static void send_http_error(int cfd, int status, const char *reason, const char *msg) {
    char body[1024];
    int n = snprintf(body, sizeof(body), "%s\n", msg ? msg : reason);
    if (n < 0) {
        n = 0;
    }
    size_t len = (size_t)n >= sizeof(body) ? sizeof(body) - 1U : (size_t)n;
    send_http_response(cfd, status, reason, "text/plain; charset=utf-8", body, len);
}

static int query_has_strip_plugins(const char *query) {
    if (!query) {
        return 0;
    }
    const char *p = strstr(query, "strip_encrypted_plugins=");
    if (!p) {
        return 0;
    }
    p += strlen("strip_encrypted_plugins=");
    return (p[0] == '1' || strncasecmp(p, "true", 4) == 0);
}

static int parse_content_length(const char *headers, uint64_t *len_out) {
    const char *line = headers;
    while (line && *line) {
        const char *eol = strstr(line, "\r\n");
        size_t llen = eol ? (size_t)(eol - line) : strlen(line);
        if (llen > 15U && strncasecmp(line, "Content-Length:", 15) == 0) {
            const char *v = line + 15;
            while (*v == ' ' || *v == '\t') {
                v++;
            }
            if (!isdigit((unsigned char)*v)) {
                return -1;
            }
            char *endp = NULL;
            errno = 0;
            unsigned long long val = strtoull(v, &endp, 10);
            if (errno != 0 || endp == v) {
                return -1;
            }
            *len_out = (uint64_t)val;
            return 0;
        }
        if (!eol) {
            break;
        }
        line = eol + 2;
    }
    return -1;
}

static void handle_http_client(int cfd) {
    struct timeval tv;
    tv.tv_sec = 60;
    tv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t *buf = (uint8_t *)malloc(HTTP_MAX_HEADER + 1U);
    if (!buf) {
        return;
    }
    size_t used = 0;
    uint8_t *hdr_end = NULL;

    while (used < HTTP_MAX_HEADER) {
        ssize_t r = read(cfd, buf + used, HTTP_MAX_HEADER - used);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            return;
        }
        if (r == 0) {
            break;
        }
        used += (size_t)r;
        buf[used] = '\0';
        char *found = strstr((char *)buf, "\r\n\r\n");
        if (found) {
            hdr_end = (uint8_t *)found + 4;
            break;
        }
    }

    if (!hdr_end) {
        send_http_error(cfd, 400, "Bad Request", "malformed or oversized HTTP headers");
        free(buf);
        return;
    }

    // Parse request line: METHOD TARGET HTTP/1.x
    char method[16] = {0};
    char target[512] = {0};
    if (sscanf((char *)buf, "%15s %511s", method, target) != 2) {
        send_http_error(cfd, 400, "Bad Request", "invalid HTTP request line");
        free(buf);
        return;
    }

    char *query = strchr(target, '?');
    if (query) {
        *query++ = '\0';
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/healthz") == 0) {
        size_t n = oneios_trust_file_count(ONEIOS_USER_TRUST_FILE);
        char body[128];
        int blen = snprintf(body, sizeof(body), "{\"ok\":true,\"trust_hashes\":%zu}\n", n);
        send_http_response(cfd, 200, "OK", "application/json", body, (size_t)blen);
        free(buf);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/apps") == 0) {
        char err[512];
        char *json = oneios_ipalist_user_apps_json(err, sizeof(err));
        if (!json) {
            send_http_error(cfd, 500, "Internal Server Error", err);
        } else {
            send_http_response(cfd, 200, "OK", "application/json", json, strlen(json));
            free(json);
        }
        free(buf);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(target, "/install") == 0) {
        uint64_t content_len = 0;
        if (parse_content_length((const char *)buf, &content_len) != 0 || content_len == 0) {
            send_http_error(cfd, 400, "Bad Request", "Content-Length required for POST /install");
            free(buf);
            return;
        }
        if (content_len > HTTP_MAX_UPLOAD) {
            send_http_error(cfd, 413, "Payload Too Large", "IPA exceeds 2 GiB upload limit");
            free(buf);
            return;
        }

        int strip_plugins = query_has_strip_plugins(query);
        mkdir_p("/private/var/tmp", 01777);
        char upload_path[] = "/private/var/tmp/oneios-ipa-upload-XXXXXX.ipa";
        int ufd = mkstemps(upload_path, 4);
        if (ufd < 0) {
            send_http_error(cfd, 500, "Internal Server Error", "failed creating upload temp file");
            free(buf);
            return;
        }

        size_t header_bytes = (size_t)(hdr_end - buf);
        size_t leftover = used - header_bytes;
        uint64_t remaining = content_len;
        int upload_ok = 1;

        if (leftover > 0) {
            size_t take = (uint64_t)leftover > remaining ? (size_t)remaining : leftover;
            if (write_all(ufd, hdr_end, take) != 0) {
                upload_ok = 0;
            }
            remaining -= take;
        }
        free(buf);
        buf = NULL;

        if (upload_ok && remaining > 0) {
            uint8_t *chunk = (uint8_t *)malloc(ZIP_CHUNK_SIZE);
            if (!chunk) {
                upload_ok = 0;
            } else {
                while (remaining > 0) {
                    size_t want = remaining > ZIP_CHUNK_SIZE ? ZIP_CHUNK_SIZE : (size_t)remaining;
                    ssize_t r = read(cfd, chunk, want);
                    if (r < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        upload_ok = 0;
                        break;
                    }
                    if (r == 0) {
                        upload_ok = 0;
                        break;
                    }
                    if (write_all(ufd, chunk, (size_t)r) != 0) {
                        upload_ok = 0;
                        break;
                    }
                    remaining -= (size_t)r;
                }
                free(chunk);
            }
        }
        close(ufd);

        if (!upload_ok || remaining != 0) {
            unlink(upload_path);
            send_http_error(cfd, 400, "Bad Request", "incomplete IPA upload");
            return;
        }

        char err[512];
        size_t signed_count = 0;
        int irc = install_ipa_pipeline(upload_path, strip_plugins, &signed_count, err, sizeof(err));
        unlink(upload_path);

        if (irc != 0) {
            log_msg("oneios-ipa: POST /install failed: %s", err);
            send_http_error(cfd, 500, "Internal Server Error", err);
        } else {
            char body[160];
            int blen = snprintf(body,
                                sizeof(body),
                                "{\"ok\":true,\"signed\":%zu,\"trust_hashes\":%zu}\n",
                                signed_count,
                                oneios_trust_file_count(ONEIOS_USER_TRUST_FILE));
            send_http_response(cfd, 200, "OK", "application/json", body, (size_t)blen);
        }
        return;
    }

    send_http_error(cfd, 404, "Not Found", "unknown route");
    free(buf);
}

static int cmd_watch(const char *bind_ip, uint16_t port) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct in_addr bind_addr;
    if (!bind_ip || inet_pton(AF_INET, bind_ip, &bind_addr) != 1) {
        log_msg("oneios-ipa: invalid IPv4 bind address: %s", bind_ip ? bind_ip : "(null)");
        return 2;
    }

    // Immediately reload persisted trust hashes at boot so installed apps launch right away.
    size_t loaded = 0;
    char err[512];
    if (oneios_trust_reload_file(ONEIOS_USER_TRUST_FILE, &loaded, err, sizeof(err)) != 0) {
        log_msg("oneios-ipa: boot trust-reload warning: %s", err);
    } else {
        log_msg("oneios-ipa: boot trust-reload loaded %zu hash(es)", loaded);
    }

    // Start kqueue watcher thread for /private/var/containers/Bundle/Application.
    pthread_t watch_tid;
    int have_thread = (pthread_create(&watch_tid, NULL, kqueue_watch_thread, NULL) == 0);
    if (!have_thread) {
        log_msg("oneios-ipa: failed to start kqueue watcher thread: %s", strerror(errno));
    }

    // Bind TCP HTTP server on bind_ip:port (127.0.0.1 by default).
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        log_msg("oneios-ipa: socket() failed: %s", strerror(errno));
        g_stop = 1;
        if (have_thread) {
            pthread_join(watch_tid, NULL);
        }
        return 1;
    }
    int one = 1;
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = bind_addr;
    addr.sin_port = htons(port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        log_msg("oneios-ipa: bind(%s:%u) failed: %s", bind_ip, (unsigned)port, strerror(errno));
        close(sfd);
        g_stop = 1;
        if (have_thread) {
            pthread_join(watch_tid, NULL);
        }
        return 1;
    }
    if (listen(sfd, 16) != 0) {
        log_msg("oneios-ipa: listen() failed: %s", strerror(errno));
        close(sfd);
        g_stop = 1;
        if (have_thread) {
            pthread_join(watch_tid, NULL);
        }
        return 1;
    }

    log_msg("oneios-ipa: watching %s and listening on %s:%u", BUNDLE_APPS_DIR, bind_ip, (unsigned)port);

    while (!g_stop) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(sfd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (g_stop) {
                break;
            }
            continue;
        }
        handle_http_client(cfd);
        close(cfd);
    }

    close(sfd);
    if (have_thread) {
        pthread_join(watch_tid, NULL);
    }
    log_msg("oneios-ipa: stopped");
    return 0;
}

// ---------------------------------------------------------------------------
// CLI entry point
// ---------------------------------------------------------------------------

static void usage(void) {
    fprintf(stderr,
            "usage:\n"
            "  oneios-ipa trust-reload\n"
            "  oneios-ipa install <path.ipa> [--strip-encrypted-plugins]\n"
            "  oneios-ipa sign-bundle <path/to/App.app> [--strip-encrypted-plugins]\n"
            "  oneios-ipa uninstall <bundleId>\n"
            "  oneios-ipa list\n"
            "  oneios-ipa watch [--bind 127.0.0.1] [--port 8098]\n"
            "  oneios-ipa auth-login --email <apple_id> [--code <6digits>] [--sapd <url>] [--guid <12hex>]\n"
            "  oneios-ipa auth-status [--sapd <url>]\n"
            "  oneios-ipa auth-logout\n"
            "  oneios-ipa store-download --adam-id <id> [--ext-vrs-id <ver>] [--out <path.ipa>] [--install] [--strip-encrypted-plugins] [--sapd <url>]\n");
}

int main(int argc, char **argv) {
    raise_jetsam_limit();
    signal(SIGPIPE, SIG_IGN);

    if (argc < 2) {
        usage();
        return 2;
    }

    const char *cmd = argv[1];
    char err[512];

    if (strcmp(cmd, "trust-reload") == 0) {
        size_t loaded = 0;
        if (oneios_trust_reload_file(ONEIOS_USER_TRUST_FILE, &loaded, err, sizeof(err)) != 0) {
            fprintf(stderr, "oneios-ipa: trust-reload failed: %s\n", err);
            return 1;
        }
        printf("loaded %zu hash(es) from %s\n", loaded, ONEIOS_USER_TRUST_FILE);
        return 0;
    }

    if (strcmp(cmd, "install") == 0) {
        if (argc < 3) {
            usage();
            return 2;
        }
        const char *ipa_path = argv[2];
        int strip_plugins = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--strip-encrypted-plugins") == 0) {
                strip_plugins = 1;
            } else {
                fprintf(stderr, "oneios-ipa: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        size_t signed_count = 0;
        if (install_ipa_pipeline(ipa_path, strip_plugins, &signed_count, err, sizeof(err)) != 0) {
            fprintf(stderr, "oneios-ipa: install failed: %s\n", err);
            return 1;
        }
        printf("installed %s (%zu Mach-O(s) signed)\n", ipa_path, signed_count);
        return 0;
    }

    if (strcmp(cmd, "sign-bundle") == 0) {
        if (argc < 3) {
            usage();
            return 2;
        }
        const char *app_path = argv[2];
        int strip_plugins = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--strip-encrypted-plugins") == 0) {
                strip_plugins = 1;
            } else {
                fprintf(stderr, "oneios-ipa: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        size_t signed_count = 0;
        if (oneios_adhocsign_bundle(app_path, strip_plugins, &signed_count, err, sizeof(err)) != 0) {
            fprintf(stderr, "oneios-ipa: sign-bundle failed: %s\n", err);
            return 1;
        }
        printf("signed %zu Mach-O(s) in %s\n", signed_count, app_path);
        return 0;
    }

    if (strcmp(cmd, "uninstall") == 0) {
        if (argc != 3) {
            usage();
            return 2;
        }
        if (oneios_ipauninstall_app(argv[2], err, sizeof(err)) != 0) {
            fprintf(stderr, "oneios-ipa: uninstall failed: %s\n", err);
            return 1;
        }
        printf("uninstalled %s\n", argv[2]);
        return 0;
    }

    if (strcmp(cmd, "list") == 0) {
        char *json = oneios_ipalist_user_apps_json(err, sizeof(err));
        if (!json) {
            fprintf(stderr, "oneios-ipa: list failed: %s\n", err);
            return 1;
        }
        printf("%s\n", json);
        free(json);
        return 0;
    }

    if (strcmp(cmd, "watch") == 0) {
        const char *bind_ip = "127.0.0.1";
        uint16_t port = 8098U;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
                bind_ip = argv[++i];
            } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                long p = strtol(argv[++i], NULL, 10);
                if (p <= 0 || p > 65535) {
                    fprintf(stderr, "oneios-ipa: invalid port: %s\n", argv[i]);
                    return 2;
                }
                port = (uint16_t)p;
            } else {
                fprintf(stderr, "oneios-ipa: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_watch(bind_ip, port);
    }

    if (strcmp(cmd, "auth-login") == 0) {
        const char *email = NULL;
        const char *code = NULL;
        const char *sapd_url = getenv("ONEIOS_SAPD_URL");
        const char *guid = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--email") == 0 && i + 1 < argc) {
                email = argv[++i];
            } else if (strcmp(argv[i], "--code") == 0 && i + 1 < argc) {
                code = argv[++i];
            } else if (strcmp(argv[i], "--sapd") == 0 && i + 1 < argc) {
                sapd_url = argv[++i];
            } else if (strcmp(argv[i], "--guid") == 0 && i + 1 < argc) {
                guid = argv[++i];
            } else {
                fprintf(stderr, "oneios-ipa auth-login: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        return oneios_mzauth_login(email, code, sapd_url, guid);
    }

    if (strcmp(cmd, "auth-status") == 0) {
        const char *sapd_url = getenv("ONEIOS_SAPD_URL");
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--sapd") == 0 && i + 1 < argc) {
                sapd_url = argv[++i];
            } else {
                fprintf(stderr, "oneios-ipa auth-status: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        return oneios_mzauth_status(sapd_url);
    }

    if (strcmp(cmd, "auth-logout") == 0) {
        return oneios_mzauth_logout();
    }

    if (strcmp(cmd, "store-download") == 0) {
        const char *adam_id = NULL;
        const char *ext_vrs_id = NULL;
        const char *out_path = NULL;
        const char *sapd_url = getenv("ONEIOS_SAPD_URL");
        int do_install = 0;
        int strip_plugins = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--adam-id") == 0 && i + 1 < argc) {
                adam_id = argv[++i];
            } else if (strcmp(argv[i], "--ext-vrs-id") == 0 && i + 1 < argc) {
                ext_vrs_id = argv[++i];
            } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
                out_path = argv[++i];
            } else if (strcmp(argv[i], "--sapd") == 0 && i + 1 < argc) {
                sapd_url = argv[++i];
            } else if (strcmp(argv[i], "--install") == 0) {
                do_install = 1;
            } else if (strcmp(argv[i], "--strip-encrypted-plugins") == 0) {
                strip_plugins = 1;
            } else {
                fprintf(stderr, "oneios-ipa store-download: unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        if (!adam_id) {
            fprintf(stderr, "oneios-ipa store-download: --adam-id is required\n");
            return 2;
        }
        char default_path[256];
        if (!out_path) {
            snprintf(default_path, sizeof(default_path), "/private/var/tmp/oneios-store-%s.ipa", adam_id);
            out_path = default_path;
        }
        if (oneios_mzauth_download(adam_id, ext_vrs_id, sapd_url, out_path, err, sizeof(err)) != 0) {
            fprintf(stderr, "oneios-ipa store-download failed: %s\n", err);
            return 1;
        }
        if (do_install) {
            size_t signed_count = 0;
            if (install_ipa_pipeline(out_path, strip_plugins, &signed_count, err, sizeof(err)) != 0) {
                fprintf(stderr, "oneios-ipa store-download: install failed: %s\n", err);
                return 1;
            }
            printf("installed %s (%zu Mach-O(s) signed)\n", out_path, signed_count);
        }
        return 0;
    }

    usage();
    return 2;
}
