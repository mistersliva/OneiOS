// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure-C decision and validation helpers for OneiOS's standalone MZAuth (Store-only)
// flow via loopback sapd. Shared by userland/store/oneios_mzauth.m and host unit tests.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline void oneios_mzauth_secure_zero_c(void *ptr, size_t len)
{
    if (!ptr || len == 0)
        return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
}

static inline int oneios_mzauth_validate_2fa_code_c(const char *code)
{
    if (!code)
        return 0;
    size_t n = strlen(code);
    if (n != 6)
        return 0;
    for (size_t i = 0; i < 6; ++i) {
        if (code[i] < '0' || code[i] > '9')
            return 0;
    }
    return 1;
}

static inline int oneios_mzauth_validate_guid_c(const char *guid)
{
    if (!guid)
        return 0;
    size_t n = strlen(guid);
    if (n != 12)
        return 0;
    for (size_t i = 0; i < 12; ++i) {
        char c = guid[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
        if (!ok)
            return 0;
    }
    return 1;
}

/* Returns 1 when Apple's MZAuth response indicates a real 2FA verification code is required. */
static inline int oneios_mzauth_is_2fa_challenge_c(const char *customer_msg, const char *failure_type)
{
    if (customer_msg && strcmp(customer_msg, "MZFinance.BadLogin.Configurator_message") == 0)
        return 1;
    if (failure_type && (strcmp(failure_type, "-5000") == 0 || strcmp(failure_type, "5000") == 0) &&
        customer_msg && strstr(customer_msg, "Configurator") != NULL)
        return 1;
    return 0;
}

/* Normalizes macOS iTunes storefront suffix ",32" to iOS ",29". Returns 1 on success. */
static inline int oneios_mzauth_normalize_storefront_c(const char *in, char *out, size_t out_cap)
{
    if (!in || !out || out_cap == 0)
        return 0;
    size_t len = strlen(in);
    if (len + 1 > out_cap)
        return 0;
    memcpy(out, in, len + 1);
    char *pos = strstr(out, ",32");
    if (pos) {
        pos[1] = '2';
        pos[2] = '9';
    }
    return 1;
}

/* Extracts pod prefix (e.g. "p25") from "p25-buy.itunes.apple.com". Defaults to "p25". */
static inline int oneios_mzauth_extract_pod_from_host_c(const char *host, char *pod_out, size_t pod_cap)
{
    if (!pod_out || pod_cap < 4)
        return 0;
    if (host && host[0] == 'p') {
        const char *dash = strchr(host, '-');
        if (dash && dash > host + 1) {
            size_t plen = (size_t)(dash - host);
            int digits_ok = 1;
            for (size_t i = 1; i < plen; ++i) {
                if (host[i] < '0' || host[i] > '9') {
                    digits_ok = 0;
                    break;
                }
            }
            if (digits_ok && plen + 1 <= pod_cap) {
                memcpy(pod_out, host, plen);
                pod_out[plen] = '\0';
                return 1;
            }
        }
    }
    memcpy(pod_out, "p25", 4);
    return 1;
}

/* Formats the password field for MZAuth: password alone (attempt 1) or password+code (attempt 2).
 * Caller must zero `out` with oneios_mzauth_secure_zero_c after use. */
static inline int oneios_mzauth_format_password_c(const char *password, const char *code, char *out, size_t out_cap)
{
    if (!password || password[0] == '\0' || !out || out_cap == 0)
        return 0;
    size_t plen = strlen(password);
    size_t clen = (code && code[0] != '\0') ? strlen(code) : 0;
    if (clen > 0 && !oneios_mzauth_validate_2fa_code_c(code))
        return 0;
    if (plen + clen + 1 > out_cap)
        return 0;
    memcpy(out, password, plen);
    if (clen > 0)
        memcpy(out + plen, code, clen);
    out[plen + clen] = '\0';
    return 1;
}

/* Detect whether an MZFinance response demands Type 2 AMD ADI provisioning (SP/RP)
 * rather than a 2FA challenge or credential error. */
static inline int oneios_mzauth_is_amd_provisioning_action_c(const char *customer_message)
{
    if (!customer_message || customer_message[0] == '\0')
        return 0;
    return strstr(customer_message, "AMD-Action:") != NULL;
}

#ifdef __cplusplus
}
#endif
