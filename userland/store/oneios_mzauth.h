// SPDX-License-Identifier: BSD-2-Clause-Patent
// Standalone Store-only MZAuth client via loopback sapd (independent of akd / Anisette / iCloud).
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ONEIOS_MZAUTH_SESSION_PATH
#define ONEIOS_MZAUTH_SESSION_PATH "/private/var/oneios/mzauth-session.plist"
#endif
#define ONEIOS_MZAUTH_DEFAULT_SAPD_URL "http://127.0.0.1:8099/sign"

/* Interactive/CLI MZAuth login via sapd.
 * Password is read securely from TTY/stdin (never passed in argv and never logged or stored).
 * Returns:
 *   0 on authenticated session saved to ONEIOS_MZAUTH_SESSION_PATH (mode 0600),
 *   3 when Apple requires a real 6-digit 2FA code (re-run with --code <6digits>),
 *   1 on authentication or network failure. */
int oneios_mzauth_login(const char *email, const char *twofa_code, const char *sapd_url, const char *guid_opt);

/* Prints non-secret MZAuth session status and loopback sapd health. Returns 0 if signed in, 1 otherwise. */
int oneios_mzauth_status(const char *sapd_url);

/* Deletes ONEIOS_MZAUTH_SESSION_PATH. Returns 0 on success. */
int oneios_mzauth_logout(void);

/* Downloads an App Store IPA using the saved MZAuth session + sapd via volumeStoreDownloadProduct.
 * Writes the IPA to out_path (caller-owned buffer or default path). Returns 0 on success. */
int oneios_mzauth_download(const char *adam_id, const char *ext_vrs_id, const char *sapd_url, const char *out_path,
                           char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif
