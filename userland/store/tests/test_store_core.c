// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for oneios_codesign_core.c (Mach-O cryptid inspection,
// ad-hoc signing + Team ID & XML/DER entitlements preservation + fresh vnode,
// CDHash & page-hash verification, FAT signing, v2 TrustCache builder, and
// atomic trustfile persistence).

#define _POSIX_C_SOURCE 200809L

#include "../oneios_codesign_core.h"
#include "../oneios_mzauth_core.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void wr_be64(uint8_t *p, uint64_t v) {
    wr_be32(p, (uint32_t)(v >> 32));
    wr_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

static void write_file_bytes(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0);
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, data + done, len - done);
        assert(w > 0);
        done += (size_t)w;
    }
    assert(fchmod(fd, mode) == 0);
    assert(close(fd) == 0);
}

static uint8_t *read_file_bytes(const char *path, size_t *len_out) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    size_t len = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(len > 0 ? len : 1U);
    assert(buf != NULL);
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        assert(r > 0);
        done += (size_t)r;
    }
    close(fd);
    *len_out = len;
    return buf;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned v = 0;
        assert(sscanf(hex + i * 2U, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

// ---------------------------------------------------------------------------
// Synthetic Mach-O builder for deterministic testing
// ---------------------------------------------------------------------------

// Builds a synthetic thin arm64/arm64e Mach-O with:
//   - __TEXT segment (0..8192) containing 1 section at fileoff=4096
//   - __LINKEDIT segment (8192..end)
//   - optional LC_ENCRYPTION_INFO_64 with given cryptid
//   - optional existing LC_CODE_SIGNATURE SuperBlob containing ident, team_id,
//     XML entitlements blob (0xFADE7171), and DER entitlements blob (0xFADE7172)
static uint8_t *build_synthetic_macho(uint32_t cpusubtype,
                                      uint32_t filetype,
                                      int include_crypt,
                                      uint32_t cryptid,
                                      int include_sig,
                                      const char *orig_ident,
                                      const char *orig_team,
                                      const uint8_t *xml_ent_body,
                                      size_t xml_ent_body_len,
                                      const uint8_t *der_ent_body,
                                      size_t der_ent_body_len,
                                      size_t *out_len) {
    size_t base_code_len = 8192U + 1024U; // 8 KiB __TEXT + 1 KiB __LINKEDIT payload

    uint8_t *sb = NULL;
    size_t sb_len = 0;
    if (include_sig) {
        // Build a valid minimal existing CodeDirectory v0x20400 with ident & teamOffset.
        size_t id_len = strlen(orig_ident) + 1U;
        size_t tm_len = orig_team ? (strlen(orig_team) + 1U) : 0U;
        uint32_t cd_len = (uint32_t)(88U + id_len + tm_len);
        uint8_t *cd = (uint8_t *)calloc(1, cd_len);
        assert(cd != NULL);
        wr_be32(cd + 0, 0xFADE0C02U);
        wr_be32(cd + 4, cd_len);
        wr_be32(cd + 8, 0x00020400U);
        wr_be32(cd + 12, 0U);
        wr_be32(cd + 16, cd_len); // hashOffset
        wr_be32(cd + 20, 88U);    // identOffset
        wr_be32(cd + 24, 0U);
        wr_be32(cd + 28, 0U);
        wr_be32(cd + 32, (uint32_t)base_code_len);
        cd[36] = 32;
        cd[37] = 2; // SHA-256
        cd[39] = 12;
        if (orig_team) {
            wr_be32(cd + 48, (uint32_t)(88U + id_len)); // teamOffset
        }
        memcpy(cd + 88U, orig_ident, id_len);
        if (orig_team) {
            memcpy(cd + 88U + id_len, orig_team, tm_len);
        }

        size_t xml_blob_len = xml_ent_body ? (8U + xml_ent_body_len) : 0U;
        size_t der_blob_len = der_ent_body ? (8U + der_ent_body_len) : 0U;
        uint32_t nparts = 1U + (xml_ent_body ? 1U : 0U) + (der_ent_body ? 1U : 0U);
        size_t hdr = 12U + nparts * 8U;
        sb_len = hdr + cd_len + xml_blob_len + der_blob_len;
        sb = (uint8_t *)calloc(1, sb_len);
        assert(sb != NULL);
        wr_be32(sb + 0, 0xFADE0CC0U);
        wr_be32(sb + 4, (uint32_t)sb_len);
        wr_be32(sb + 8, nparts);

        uint32_t idx = 0;
        uint32_t cur = (uint32_t)hdr;
        wr_be32(sb + 12U + idx * 8U, 0U);
        wr_be32(sb + 12U + idx * 8U + 4U, cur);
        memcpy(sb + cur, cd, cd_len);
        cur += cd_len;
        idx++;

        if (xml_ent_body) {
            wr_be32(sb + 12U + idx * 8U, 5U);
            wr_be32(sb + 12U + idx * 8U + 4U, cur);
            wr_be32(sb + cur, 0xFADE7171U);
            wr_be32(sb + cur + 4U, (uint32_t)xml_blob_len);
            memcpy(sb + cur + 8U, xml_ent_body, xml_ent_body_len);
            cur += (uint32_t)xml_blob_len;
            idx++;
        }
        if (der_ent_body) {
            wr_be32(sb + 12U + idx * 8U, 7U);
            wr_be32(sb + 12U + idx * 8U + 4U, cur);
            wr_be32(sb + cur, 0xFADE7172U);
            wr_be32(sb + cur + 4U, (uint32_t)der_blob_len);
            memcpy(sb + cur + 8U, der_ent_body, der_ent_body_len);
            cur += (uint32_t)der_blob_len;
            idx++;
        }
        free(cd);
    }

    size_t total_len = base_code_len + sb_len;
    uint8_t *buf = (uint8_t *)calloc(1, total_len);
    assert(buf != NULL);

    // Fill deterministic non-zero code/linkedit bytes so page hashing is non-trivial.
    for (size_t i = 4096U; i < base_code_len; i++) {
        buf[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }

    // Load command sizes:
    //   __TEXT LC_SEGMENT_64 + 1 section = 72 + 80 = 152
    //   __LINKEDIT LC_SEGMENT_64 = 72
    //   optional LC_ENCRYPTION_INFO_64 = 24
    //   optional LC_CODE_SIGNATURE = 16
    uint32_t ncmds = 2U + (include_crypt ? 1U : 0U) + (include_sig ? 1U : 0U);
    uint32_t sizeofcmds = 152U + 72U + (include_crypt ? 24U : 0U) + (include_sig ? 16U : 0U);

    // mach_header_64
    wr_le32(buf + 0, 0xFEEDFACFU);
    wr_le32(buf + 4, 0x0100000CU); // CPU_TYPE_ARM64
    wr_le32(buf + 8, cpusubtype);
    wr_le32(buf + 12, filetype);
    wr_le32(buf + 16, ncmds);
    wr_le32(buf + 20, sizeofcmds);
    wr_le32(buf + 24, 0x00200085U);

    size_t pos = 32U;

    // __TEXT segment + 1 __text section at fileoff 4096
    wr_le32(buf + pos + 0, 0x19U);
    wr_le32(buf + pos + 4, 152U);
    memcpy(buf + pos + 8, "__TEXT", 6);
    wr_le64(buf + pos + 24, 0x100000000ULL); // vmaddr
    wr_le64(buf + pos + 32, 0x4000ULL);      // vmsize
    wr_le64(buf + pos + 40, 0ULL);           // fileoff
    wr_le64(buf + pos + 48, 8192ULL);        // filesize
    wr_le32(buf + pos + 56, 5U);
    wr_le32(buf + pos + 60, 5U);
    wr_le32(buf + pos + 64, 1U); // nsects
    // section_64
    memcpy(buf + pos + 72, "__text", 6);
    memcpy(buf + pos + 88, "__TEXT", 6);
    wr_le64(buf + pos + 104, 0x100001000ULL); // addr
    wr_le64(buf + pos + 112, 4096ULL);        // size
    wr_le32(buf + pos + 120, 4096U);          // offset
    pos += 152U;

    // __LINKEDIT segment
    wr_le32(buf + pos + 0, 0x19U);
    wr_le32(buf + pos + 4, 72U);
    memcpy(buf + pos + 8, "__LINKEDIT", 10);
    wr_le64(buf + pos + 24, 0x100004000ULL);
    wr_le64(buf + pos + 32, 0x4000ULL);
    wr_le64(buf + pos + 40, 8192ULL);
    wr_le64(buf + pos + 48, total_len - 8192ULL);
    wr_le32(buf + pos + 56, 1U);
    wr_le32(buf + pos + 60, 1U);
    pos += 72U;

    if (include_crypt) {
        wr_le32(buf + pos + 0, 0x2CU); // LC_ENCRYPTION_INFO_64
        wr_le32(buf + pos + 4, 24U);
        wr_le32(buf + pos + 8, 4096U);
        wr_le32(buf + pos + 12, 4096U);
        wr_le32(buf + pos + 16, cryptid);
        pos += 24U;
    }

    if (include_sig) {
        wr_le32(buf + pos + 0, 0x1DU); // LC_CODE_SIGNATURE
        wr_le32(buf + pos + 4, 16U);
        wr_le32(buf + pos + 8, (uint32_t)base_code_len);
        wr_le32(buf + pos + 12, (uint32_t)sb_len);
        pos += 16U;
        memcpy(buf + base_code_len, sb, sb_len);
        free(sb);
    }

    assert(pos == 32U + sizeofcmds);
    *out_len = total_len;
    return buf;
}

// Independently verifies every field of a signed thin arm64 Mach-O buffer.
static void verify_signed_thin_macho(const uint8_t *buf,
                                     size_t len,
                                     const char *expected_ident,
                                     const char *expected_team,
                                     const uint8_t *expected_info_sha256,
                                     const uint8_t *expected_res_sha256,
                                     const uint8_t *expected_xml_body,
                                     size_t expected_xml_body_len,
                                     const uint8_t *expected_der_body,
                                     size_t expected_der_body_len,
                                     uint64_t expected_execseg_flags,
                                     const uint8_t expected_cdhash[20]) {
    assert(len >= 32U);
    assert(rd_le32(buf) == 0xFEEDFACFU);
    uint32_t ncmds = rd_le32(buf + 16);
    uint32_t sizeofcmds = rd_le32(buf + 20);
    assert(32U + sizeofcmds <= len);

    uint64_t linkedit_off = 0, linkedit_fsz = 0, linkedit_vmsz = 0;
    uint64_t text_off = 0, text_fsz = 0;
    uint32_t sig_off = 0, sig_size = 0;
    int got_linkedit = 0, got_text = 0, got_sig = 0;

    size_t pos = 32U;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = rd_le32(buf + pos);
        uint32_t cmdsize = rd_le32(buf + pos + 4);
        if (cmd == 0x19U) {
            if (memcmp(buf + pos + 8, "__LINKEDIT", 10) == 0) {
                got_linkedit = 1;
                linkedit_vmsz = rd_le64(buf + pos + 32);
                linkedit_off = rd_le64(buf + pos + 40);
                linkedit_fsz = rd_le64(buf + pos + 48);
            } else if (memcmp(buf + pos + 8, "__TEXT", 6) == 0) {
                got_text = 1;
                text_off = rd_le64(buf + pos + 40);
                text_fsz = rd_le64(buf + pos + 48);
            }
        } else if (cmd == 0x1DU) {
            got_sig = 1;
            sig_off = rd_le32(buf + pos + 8);
            sig_size = rd_le32(buf + pos + 12);
        }
        pos += cmdsize;
    }

    assert(got_text && got_linkedit && got_sig);
    assert((uint64_t)sig_off + (uint64_t)sig_size == len);
    assert(linkedit_off + linkedit_fsz == len);
    assert((linkedit_vmsz & 0x3FFFULL) == 0);
    assert(linkedit_vmsz >= linkedit_fsz);

    const uint8_t *sb = buf + sig_off;
    assert(rd_be32(sb + 0) == 0xFADE0CC0U);
    uint32_t sb_len = rd_be32(sb + 4);
    uint32_t nblobs = rd_be32(sb + 8);
    assert(sb_len <= sig_size);

    const uint8_t *cd = NULL;
    uint32_t cd_len = 0;
    const uint8_t *req = NULL;
    uint32_t req_len = 0;
    const uint8_t *xml = NULL;
    uint32_t xml_len = 0;
    const uint8_t *der = NULL;
    uint32_t der_len = 0;

    for (uint32_t i = 0; i < nblobs; i++) {
        uint32_t slot = rd_be32(sb + 12U + i * 8U);
        uint32_t boff = rd_be32(sb + 12U + i * 8U + 4U);
        uint32_t magic = rd_be32(sb + boff);
        uint32_t blen = rd_be32(sb + boff + 4U);
        assert(boff + blen <= sb_len);
        if (slot == 0U && magic == 0xFADE0C02U) {
            cd = sb + boff;
            cd_len = blen;
        } else if (slot == 2U && magic == 0xFADE0C01U) {
            req = sb + boff;
            req_len = blen;
        } else if (slot == 5U && magic == 0xFADE7171U) {
            xml = sb + boff;
            xml_len = blen;
        } else if (slot == 7U && magic == 0xFADE7172U) {
            der = sb + boff;
            der_len = blen;
        }
    }

    assert(cd != NULL && req != NULL && req_len == 12U);
    assert(rd_be32(cd + 8) == 0x00020400U); // version
    assert(rd_be32(cd + 12) == 0x2U);       // CS_ADHOC
    uint32_t hash_off = rd_be32(cd + 16);
    uint32_t ident_off = rd_be32(cd + 20);
    uint32_t n_special = rd_be32(cd + 24);
    uint32_t n_code = rd_be32(cd + 28);
    uint32_t code_limit = rd_be32(cd + 32);
    assert(code_limit == sig_off);
    assert(cd[36] == 32 && cd[37] == 2 && cd[39] == 12);
    assert(strcmp((const char *)(cd + ident_off), expected_ident) == 0);

    uint32_t team_off = rd_be32(cd + 48);
    if (expected_team) {
        assert(team_off != 0 && team_off < hash_off);
        assert(strcmp((const char *)(cd + team_off), expected_team) == 0);
    } else {
        assert(team_off == 0);
    }

    assert(rd_be64(cd + 64) == text_off);
    assert(rd_be64(cd + 72) == text_fsz);
    assert(rd_be64(cd + 80) == expected_execseg_flags);

    // Verify special slots.
    if (expected_info_sha256) {
        assert(n_special >= 1U);
        assert(memcmp(cd + hash_off - 1U * 32U, expected_info_sha256, 32U) == 0);
    }
    {
        uint8_t req_h[32];
        oneios_sha256(req, req_len, req_h);
        assert(n_special >= 2U);
        assert(memcmp(cd + hash_off - 2U * 32U, req_h, 32U) == 0);
    }
    if (expected_res_sha256) {
        assert(n_special >= 3U);
        assert(memcmp(cd + hash_off - 3U * 32U, expected_res_sha256, 32U) == 0);
    }
    if (expected_xml_body) {
        assert(xml != NULL && xml_len == 8U + expected_xml_body_len);
        assert(memcmp(xml + 8U, expected_xml_body, expected_xml_body_len) == 0);
        uint8_t xml_h[32];
        oneios_sha256(xml, xml_len, xml_h);
        assert(n_special >= 5U);
        assert(memcmp(cd + hash_off - 5U * 32U, xml_h, 32U) == 0);
    }
    if (expected_der_body) {
        assert(der != NULL && der_len == 8U + expected_der_body_len);
        assert(memcmp(der + 8U, expected_der_body, expected_der_body_len) == 0);
        uint8_t der_h[32];
        oneios_sha256(der, der_len, der_h);
        assert(n_special >= 7U);
        assert(memcmp(cd + hash_off - 7U * 32U, der_h, 32U) == 0);
    }

    // Independently verify every 4 KiB code page hash.
    assert(n_code == (code_limit + 4095U) / 4096U);
    for (uint32_t p = 0; p < n_code; p++) {
        size_t off = (size_t)p * 4096U;
        size_t chunk = (code_limit - off > 4096U) ? 4096U : (code_limit - off);
        uint8_t ph[32];
        oneios_sha256(buf + off, chunk, ph);
        assert(memcmp(cd + hash_off + (size_t)p * 32U, ph, 32U) == 0);
    }

    // Independently verify CDHash.
    uint8_t digest[32];
    oneios_sha256(cd, cd_len, digest);
    assert(memcmp(digest, expected_cdhash, 20U) == 0);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

static void test_sha_vectors(const char *tmp_dir) {
    uint8_t h1[20], h2[32], exp1[20], exp2[32];

    // Empty string
    oneios_sha1((const uint8_t *)"", 0, h1);
    hex_to_bytes("da39a3ee5e6b4b0d3255bfef95601890afd80709", exp1, 20);
    assert(memcmp(h1, exp1, 20) == 0);

    oneios_sha256((const uint8_t *)"", 0, h2);
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", exp2, 32);
    assert(memcmp(h2, exp2, 32) == 0);

    // "abc"
    oneios_sha1((const uint8_t *)"abc", 3, h1);
    hex_to_bytes("a9993e364706816aba3e25717850c26c9cd0d89d", exp1, 20);
    assert(memcmp(h1, exp1, 20) == 0);

    oneios_sha256((const uint8_t *)"abc", 3, h2);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp2, 32);
    assert(memcmp(h2, exp2, 32) == 0);

    // Multi-block NIST vector (112 bytes)
    const char *v112 =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    oneios_sha1((const uint8_t *)v112, strlen(v112), h1);
    hex_to_bytes("a49b2446a02c645bf419f995b67091253a04a259", exp1, 20);
    assert(memcmp(h1, exp1, 20) == 0);

    oneios_sha256((const uint8_t *)v112, strlen(v112), h2);
    hex_to_bytes("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1", exp2, 32);
    assert(memcmp(h2, exp2, 32) == 0);

    // File hashing helper
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/sha_test.bin", tmp_dir);
    write_file_bytes(fpath, (const uint8_t *)v112, strlen(v112), 0644);
    assert(oneios_sha1_file(fpath, h1) == 0 && memcmp(h1, exp1, 20) == 0);
    assert(oneios_sha256_file(fpath, h2) == 0 && memcmp(h2, exp2, 32) == 0);

    printf("PASS: test_sha_vectors\n");
}

static void test_macho_inspect(const char *tmp_dir) {
    char p[512];
    int is_macho = -1;
    uint32_t cid = 99;

    // 1. Plain non-Mach-O file
    snprintf(p, sizeof(p), "%s/plain.txt", tmp_dir);
    write_file_bytes(p, (const uint8_t *)"hello world, not a Mach-O binary at all!", 40, 0644);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 0 && cid == 0);

    // 2. Java .class file (0xCAFEBABE + major version 52) must NOT be misclassified as FAT Mach-O
    snprintf(p, sizeof(p), "%s/Test.class", tmp_dir);
    uint8_t jclass[64];
    memset(jclass, 0, sizeof(jclass));
    wr_be32(jclass + 0, 0xCAFEBABEU);
    wr_be32(jclass + 4, 0x00000034U); // minor=0, major=52 (> 32)
    write_file_bytes(p, jclass, sizeof(jclass), 0644);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 0 && cid == 0);

    // 3. Thin arm64 unencrypted (cryptid=0)
    size_t len0 = 0;
    uint8_t *m0 = build_synthetic_macho(0, 2, 1, 0, 0, NULL, NULL, NULL, 0, NULL, 0, &len0);
    snprintf(p, sizeof(p), "%s/thin_plain", tmp_dir);
    write_file_bytes(p, m0, len0, 0755);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 1 && cid == 0);

    // 4. Thin arm64 FairPlay-encrypted (cryptid=1)
    size_t len1 = 0;
    uint8_t *m1 = build_synthetic_macho(2, 2, 1, 1, 0, NULL, NULL, NULL, 0, NULL, 0, &len1);
    snprintf(p, sizeof(p), "%s/thin_enc", tmp_dir);
    write_file_bytes(p, m1, len1, 0755);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 1 && cid == 1);

    // 5. FAT32 combining plain arm64 + encrypted arm64e
    size_t fat_off0 = 0x4000U;
    size_t fat_off1 = ((fat_off0 + len0 + 0x3FFFU) & ~0x3FFFU);
    size_t fat_len = fat_off1 + len1;
    uint8_t *fat = (uint8_t *)calloc(1, fat_len);
    assert(fat != NULL);
    wr_be32(fat + 0, 0xCAFEBABEU);
    wr_be32(fat + 4, 2U);
    // arch 0: arm64
    wr_be32(fat + 8, 0x0100000CU);
    wr_be32(fat + 12, 0U);
    wr_be32(fat + 16, (uint32_t)fat_off0);
    wr_be32(fat + 20, (uint32_t)len0);
    wr_be32(fat + 24, 14U);
    // arch 1: arm64e (cryptid=1)
    wr_be32(fat + 28, 0x0100000CU);
    wr_be32(fat + 32, 2U);
    wr_be32(fat + 36, (uint32_t)fat_off1);
    wr_be32(fat + 40, (uint32_t)len1);
    wr_be32(fat + 44, 14U);
    memcpy(fat + fat_off0, m0, len0);
    memcpy(fat + fat_off1, m1, len1);
    snprintf(p, sizeof(p), "%s/fat32_enc", tmp_dir);
    write_file_bytes(p, fat, fat_len, 0755);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 1 && cid == 1);
    free(fat);

    // 6. FAT64 with cryptid=2
    size_t len2 = 0;
    uint8_t *m2 = build_synthetic_macho(2, 2, 1, 2, 0, NULL, NULL, NULL, 0, NULL, 0, &len2);
    size_t f64_off0 = 0x4000U;
    size_t f64_len = f64_off0 + len2;
    uint8_t *f64 = (uint8_t *)calloc(1, f64_len);
    assert(f64 != NULL);
    wr_be32(f64 + 0, 0xCAFEBABFU);
    wr_be32(f64 + 4, 1U);
    wr_be32(f64 + 8, 0x0100000CU);
    wr_be32(f64 + 12, 2U);
    wr_be64(f64 + 16, f64_off0);
    wr_be64(f64 + 24, len2);
    wr_be32(f64 + 32, 14U);
    memcpy(f64 + f64_off0, m2, len2);
    snprintf(p, sizeof(p), "%s/fat64_enc", tmp_dir);
    write_file_bytes(p, f64, f64_len, 0755);
    assert(oneios_macho_inspect(p, &is_macho, &cid) == 0);
    assert(is_macho == 1 && cid == 2);

    free(f64);
    free(m0);
    free(m1);
    free(m2);
    printf("PASS: test_macho_inspect\n");
}

static void test_adhoc_sign_preserves_team_and_entitlements(const char *tmp_dir) {
    const char *xml_str =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>application-identifier</key>"
        "<string>AB12CD34EF.com.example.origapp</string></dict></plist>";
    const uint8_t der_bytes[] = {0x70, 0x06, 0x02, 0x01, 0x01, 0xB0, 0x01, 0x00};

    size_t raw_len = 0;
    uint8_t *raw = build_synthetic_macho(2, // arm64e
                                         2, // MH_EXECUTE
                                         1,
                                         0, // cryptid=0
                                         1,
                                         "com.example.origapp",
                                         "AB12CD34EF",
                                         (const uint8_t *)xml_str,
                                         strlen(xml_str),
                                         der_bytes,
                                         sizeof(der_bytes),
                                         &raw_len);

    char p[512];
    snprintf(p, sizeof(p), "%s/OrigApp", tmp_dir);
    write_file_bytes(p, raw, raw_len, 0755);
    free(raw);

    struct stat before_st;
    assert(stat(p, &before_st) == 0);

    uint8_t info_hash[32], res_hash[32];
    oneios_sha256((const uint8_t *)"Info.plist-bytes", 16, info_hash);
    oneios_sha256((const uint8_t *)"CodeResources-bytes", 19, res_hash);

    uint8_t cdhash[20];
    assert(oneios_macho_adhoc_sign(p, NULL, info_hash, res_hash, cdhash) == 0);

    // Fresh vnode check (rename onto new file -> new inode, preserved mode).
    struct stat after_st;
    assert(stat(p, &after_st) == 0);
    assert(after_st.st_ino != before_st.st_ino);
    assert((after_st.st_mode & 0777) == 0755);

    size_t signed_len = 0;
    uint8_t *signed_buf = read_file_bytes(p, &signed_len);
    verify_signed_thin_macho(signed_buf,
                             signed_len,
                             "com.example.origapp",
                             "AB12CD34EF",
                             info_hash,
                             res_hash,
                             (const uint8_t *)xml_str,
                             strlen(xml_str),
                             der_bytes,
                             sizeof(der_bytes),
                             1ULL, // CS_EXECSEG_MAIN_BINARY
                             cdhash);
    free(signed_buf);

    // Verify read-only CDHash extraction agrees byte-for-byte.
    uint8_t read_hashes[4][20];
    size_t read_cnt = 0;
    assert(oneios_macho_get_cdhashes(p, read_hashes, 4, &read_cnt) == 0);
    assert(read_cnt == 1U);
    assert(memcmp(read_hashes[0], cdhash, 20U) == 0);

    printf("PASS: test_adhoc_sign_preserves_team_and_entitlements\n");
}

static void test_adhoc_sign_unsigned_dylib_and_refuses_encrypted(const char *tmp_dir) {
    // 1. Unsigned MH_DYLIB -> adds LC_CODE_SIGNATURE, ident_override, execSegFlags=0
    size_t dlen = 0;
    uint8_t *dbuf = build_synthetic_macho(0, 6 /* MH_DYLIB */, 0, 0, 0, NULL, NULL, NULL, 0, NULL, 0, &dlen);
    char dp[512];
    snprintf(dp, sizeof(dp), "%s/libtest.dylib", tmp_dir);
    write_file_bytes(dp, dbuf, dlen, 0755);
    free(dbuf);

    uint8_t cdhash[20];
    assert(oneios_macho_adhoc_sign(dp, "com.example.libtest", NULL, NULL, cdhash) == 0);

    size_t slen = 0;
    uint8_t *sbuf = read_file_bytes(dp, &slen);
    verify_signed_thin_macho(sbuf, slen, "com.example.libtest", NULL, NULL, NULL, NULL, 0, NULL, 0, 0ULL, cdhash);
    free(sbuf);

    // 2. Encrypted binary (cryptid=1) MUST be refused without modifying the file
    size_t elen = 0;
    uint8_t *ebuf = build_synthetic_macho(2, 2, 1, 1, 0, NULL, NULL, NULL, 0, NULL, 0, &elen);
    char ep[512];
    snprintf(ep, sizeof(ep), "%s/encrypted_bin", tmp_dir);
    write_file_bytes(ep, ebuf, elen, 0755);
    struct stat est_before;
    assert(stat(ep, &est_before) == 0);

    assert(oneios_macho_adhoc_sign(ep, NULL, NULL, NULL, cdhash) == -1);
    struct stat est_after;
    assert(stat(ep, &est_after) == 0);
    assert(est_after.st_ino == est_before.st_ino && est_after.st_size == est_before.st_size);
    free(ebuf);

    printf("PASS: test_adhoc_sign_unsigned_dylib_and_refuses_encrypted\n");
}

static void test_adhoc_sign_fat32(const char *tmp_dir) {
    size_t l64 = 0, l64e = 0;
    uint8_t *s64 = build_synthetic_macho(0, 2, 1, 0, 1, "com.example.fat", "TEAM123456", NULL, 0, NULL, 0, &l64);
    uint8_t *s64e = build_synthetic_macho(2, 2, 1, 0, 1, "com.example.fat", "TEAM123456", NULL, 0, NULL, 0, &l64e);

    size_t off0 = 0x4000U;
    size_t off1 = ((off0 + l64 + 0x3FFFU) & ~0x3FFFU);
    size_t total = off1 + l64e;
    uint8_t *fat = (uint8_t *)calloc(1, total);
    assert(fat != NULL);
    wr_be32(fat + 0, 0xCAFEBABEU);
    wr_be32(fat + 4, 2U);
    // arm64 slice first
    wr_be32(fat + 8, 0x0100000CU);
    wr_be32(fat + 12, 0U);
    wr_be32(fat + 16, (uint32_t)off0);
    wr_be32(fat + 20, (uint32_t)l64);
    wr_be32(fat + 24, 14U);
    // arm64e slice second
    wr_be32(fat + 28, 0x0100000CU);
    wr_be32(fat + 32, 2U);
    wr_be32(fat + 36, (uint32_t)off1);
    wr_be32(fat + 40, (uint32_t)l64e);
    wr_be32(fat + 44, 14U);
    memcpy(fat + off0, s64, l64);
    memcpy(fat + off1, s64e, l64e);
    free(s64);
    free(s64e);

    char fp[512];
    snprintf(fp, sizeof(fp), "%s/FatApp", tmp_dir);
    write_file_bytes(fp, fat, total, 0755);
    free(fat);

    uint8_t hashes[4][20];
    size_t cnt = 0;
    assert(oneios_macho_adhoc_sign_ex(fp, NULL, NULL, NULL, hashes, 4, &cnt) == 0);
    assert(cnt == 2U);

    size_t flen = 0;
    uint8_t *fbuf = read_file_bytes(fp, &flen);
    assert(rd_be32(fbuf) == 0xCAFEBABEU && rd_be32(fbuf + 4) == 2U);
    uint32_t o0 = rd_be32(fbuf + 16), sz0 = rd_be32(fbuf + 20);
    uint32_t o1 = rd_be32(fbuf + 36), sz1 = rd_be32(fbuf + 40);
    assert(o0 + sz0 <= flen && o1 + sz1 <= flen);
    // hashes[0] is primary (arm64e = slice 1), hashes[1] is arm64 (slice 0).
    verify_signed_thin_macho(fbuf + o1, sz1, "com.example.fat", "TEAM123456", NULL, NULL, NULL, 0, NULL, 0, 1ULL, hashes[0]);
    verify_signed_thin_macho(fbuf + o0, sz0, "com.example.fat", "TEAM123456", NULL, NULL, NULL, 0, NULL, 0, 1ULL, hashes[1]);
    free(fbuf);

    uint8_t extracted[4][20];
    size_t ecnt = 0;
    assert(oneios_macho_get_cdhashes(fp, extracted, 4, &ecnt) == 0);
    assert(ecnt == 2U);

    printf("PASS: test_adhoc_sign_fat32\n");
}

static void test_trustcache_v2_and_trustfile(const char *tmp_dir) {
    uint8_t h_a[20], h_b[20], h_c[20];
    memset(h_a, 0x11, 20);
    memset(h_b, 0x22, 20);
    memset(h_c, 0x33, 20);

    // Unsorted with duplicates: C, A, C, B, A -> unique sorted: A, B, C
    uint8_t in[5][20];
    memcpy(in[0], h_c, 20);
    memcpy(in[1], h_a, 20);
    memcpy(in[2], h_c, 20);
    memcpy(in[3], h_b, 20);
    memcpy(in[4], h_a, 20);

    uint8_t *tc = NULL;
    size_t tc_len = 0;
    assert(oneios_trustcache_build_v2(in, 5, &tc, &tc_len) == 0);
    assert(tc_len == 24U + 3U * 24U);
    assert(rd_le32(tc + 0) == 2U); // version 2
    assert(rd_le32(tc + 20) == 3U); // num_entries = 3

    // Verify entries sorted & flags
    assert(memcmp(tc + 24U + 0U * 24U, h_a, 20) == 0);
    assert(memcmp(tc + 24U + 1U * 24U, h_b, 20) == 0);
    assert(memcmp(tc + 24U + 2U * 24U, h_c, 20) == 0);
    for (size_t i = 0; i < 3U; i++) {
        const uint8_t *e = tc + 24U + i * 24U;
        assert(e[20] == 2U && e[21] == 0U && e[22] == 0U && e[23] == 0U);
    }

    // Deterministic UUID check + changes when hash set changes
    uint8_t *tc2 = NULL;
    size_t tc2_len = 0;
    assert(oneios_trustcache_build_v2(in, 5, &tc2, &tc2_len) == 0);
    assert(tc2_len == tc_len && memcmp(tc + 4, tc2 + 4, 16) == 0);
    free(tc2);

    uint8_t *tc_sub = NULL;
    size_t tc_sub_len = 0;
    assert(oneios_trustcache_build_v2(in, 2, &tc_sub, &tc_sub_len) == 0);
    assert(memcmp(tc + 4, tc_sub + 4, 16) != 0);
    free(tc_sub);
    free(tc);

    // Empty trustcache (0 entries)
    uint8_t *tc0 = NULL;
    size_t tc0_len = 0;
    assert(oneios_trustcache_build_v2(NULL, 0, &tc0, &tc0_len) == 0);
    assert(tc0_len == 24U && rd_le32(tc0 + 0) == 2U && rd_le32(tc0 + 20) == 0U);
    free(tc0);

    // Trustfile persistence: missing -> merge -> merge again -> read-only
    char tf[512];
    snprintf(tf, sizeof(tf), "%s/sub/user-trust.bin", tmp_dir);

    uint8_t (*all)[20] = NULL;
    size_t all_cnt = 99;
    assert(oneios_trustfile_merge_and_read(tf, NULL, 0, &all, &all_cnt) == 0);
    assert(all_cnt == 0 && all == NULL);
    assert(access(tf, F_OK) != 0);

    // Add [C, A, C] -> persists [A, C]
    uint8_t batch1[3][20];
    memcpy(batch1[0], h_c, 20);
    memcpy(batch1[1], h_a, 20);
    memcpy(batch1[2], h_c, 20);
    assert(oneios_trustfile_merge_and_read(tf, batch1, 3, &all, &all_cnt) == 0);
    assert(all_cnt == 2U);
    assert(memcmp(all[0], h_a, 20) == 0 && memcmp(all[1], h_c, 20) == 0);
    free(all);

    struct stat st1;
    assert(stat(tf, &st1) == 0 && st1.st_size == 40);

    // Merge [B, A] -> atomically persists [A, B, C] on fresh inode
    uint8_t batch2[2][20];
    memcpy(batch2[0], h_b, 20);
    memcpy(batch2[1], h_a, 20);
    assert(oneios_trustfile_merge_and_read(tf, batch2, 2, &all, &all_cnt) == 0);
    assert(all_cnt == 3U);
    assert(memcmp(all[0], h_a, 20) == 0 && memcmp(all[1], h_b, 20) == 0 && memcmp(all[2], h_c, 20) == 0);
    free(all);

    struct stat st2;
    assert(stat(tf, &st2) == 0 && st2.st_size == 60 && st2.st_ino != st1.st_ino);

    // Read-only verify
    assert(oneios_trustfile_merge_and_read(tf, NULL, 0, &all, &all_cnt) == 0);
    assert(all_cnt == 3U);
    assert(memcmp(all[0], h_a, 20) == 0 && memcmp(all[1], h_b, 20) == 0 && memcmp(all[2], h_c, 20) == 0);
    free(all);

    printf("PASS: test_trustcache_v2_and_trustfile\n");
}

static void test_mzauth_core(void) {
    assert(oneios_mzauth_validate_2fa_code_c("123456") == 1);
    assert(oneios_mzauth_validate_2fa_code_c("000000") == 1);
    assert(oneios_mzauth_validate_2fa_code_c("12345") == 0);
    assert(oneios_mzauth_validate_2fa_code_c("1234567") == 0);
    assert(oneios_mzauth_validate_2fa_code_c("12345a") == 0);
    assert(oneios_mzauth_validate_2fa_code_c(NULL) == 0);

    assert(oneios_mzauth_validate_guid_c("AABBCCDDEEFF") == 1);
    assert(oneios_mzauth_validate_guid_c("0123456789ab") == 1);
    assert(oneios_mzauth_validate_guid_c("short") == 0);
    assert(oneios_mzauth_validate_guid_c("AABBCCDDEEFG") == 0);
    assert(oneios_mzauth_validate_guid_c(NULL) == 0);

    assert(oneios_mzauth_is_amd_provisioning_action_c("AMD-Action:authenticate:SP") == 1);
    assert(oneios_mzauth_is_amd_provisioning_action_c("AMD-Action:authenticate:RP") == 1);
    assert(oneios_mzauth_is_amd_provisioning_action_c("MZFinance.BadLogin.Configurator_message") == 0);
    assert(oneios_mzauth_is_amd_provisioning_action_c(NULL) == 0);

    assert(oneios_mzauth_is_2fa_challenge_c("MZFinance.BadLogin.Configurator_message", NULL) == 1);
    assert(oneios_mzauth_is_2fa_challenge_c("Configurator_2fa", "-5000") == 1);
    assert(oneios_mzauth_is_2fa_challenge_c("Bad password", "-5000") == 0);
    assert(oneios_mzauth_is_2fa_challenge_c(NULL, NULL) == 0);

    char sf[64];
    assert(oneios_mzauth_normalize_storefront_c("143441-1,32", sf, sizeof(sf)) == 1);
    assert(strcmp(sf, "143441-1,29") == 0);
    assert(oneios_mzauth_normalize_storefront_c("143441-1,29", sf, sizeof(sf)) == 1);
    assert(strcmp(sf, "143441-1,29") == 0);

    char pod[16];
    assert(oneios_mzauth_extract_pod_from_host_c("p42-buy.itunes.apple.com", pod, sizeof(pod)) == 1);
    assert(strcmp(pod, "p42") == 0);
    assert(oneios_mzauth_extract_pod_from_host_c("buy.itunes.apple.com", pod, sizeof(pod)) == 1);
    assert(strcmp(pod, "p25") == 0);

    char out[64];
    assert(oneios_mzauth_format_password_c("secret", NULL, out, sizeof(out)) == 1);
    assert(strcmp(out, "secret") == 0);
    assert(oneios_mzauth_format_password_c("secret", "654321", out, sizeof(out)) == 1);
    assert(strcmp(out, "secret654321") == 0);
    assert(oneios_mzauth_format_password_c("secret", "bad", out, sizeof(out)) == 0);
    oneios_mzauth_secure_zero_c(out, sizeof(out));
    assert(out[0] == '\0');

    printf("PASS: test_mzauth_core\n");
}

int main(void) {
    char tmp_tmpl[] = "/tmp/oneios-store-test-XXXXXX";
    char *tmp_dir = mkdtemp(tmp_tmpl);
    assert(tmp_dir != NULL);

    test_sha_vectors(tmp_dir);
    test_macho_inspect(tmp_dir);
    test_adhoc_sign_preserves_team_and_entitlements(tmp_dir);
    test_adhoc_sign_unsigned_dylib_and_refuses_encrypted(tmp_dir);
    test_adhoc_sign_fat32(tmp_dir);
    test_trustcache_v2_and_trustfile(tmp_dir);
    test_mzauth_core();

    // Clean up test directory
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp_dir);
    assert(system(cmd) == 0);

    printf("ALL STORE CORE TESTS PASSED\n");
    return 0;
}
