#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Build and sign the native arm64e iOS 27 `oneios-ipa` binary.
#
# Usage:
#   userland/store/build.sh [OUT_DIR]
#
# Defaults to out/userland/store/oneios-ipa.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
OUT_DIR="${1:-$REPO_ROOT/out/userland/store}"
IOS_CLANG="$REPO_ROOT/scripts/ios/ios-clang"
ENT="$SCRIPT_DIR/oneios-ipa.entitlements"
OUT_BIN="$OUT_DIR/oneios-ipa"

if [ ! -x "$IOS_CLANG" ]; then
    echo "error: missing iOS cross-compiler wrapper: $IOS_CLANG" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

"$IOS_CLANG" \
    -O2 -Wall -Wextra -Werror \
    -fobjc-arc \
    -I"$SCRIPT_DIR" \
    "$SCRIPT_DIR/oneios_codesign_core.c" \
    "$SCRIPT_DIR/oneios_adhocsign.m" \
    "$SCRIPT_DIR/oneios_ipainstall.m" \
    "$SCRIPT_DIR/oneios_mzauth.m" \
    "$SCRIPT_DIR/oneios_ipa.m" \
    -framework Foundation \
    -lz \
    -o "$OUT_BIN"

unset IOS_CLANG
IOS_DIR="$REPO_ROOT/scripts/ios" . "$REPO_ROOT/scripts/ios/env.sh"

if command -v oneios-tool >/dev/null 2>&1; then
    oneios-tool ios sign --identifier com.oneios.ipa --entitlements "$ENT" "$OUT_BIN"
elif [ -x "$REPO_ROOT/tools/oneios-tool/target/release/oneios-tool" ]; then
    "$REPO_ROOT/tools/oneios-tool/target/release/oneios-tool" ios sign \
        --identifier com.oneios.ipa --entitlements "$ENT" "$OUT_BIN"
elif command -v ldid >/dev/null 2>&1; then
    ldid -S"$ENT" -Icom.oneios.ipa "$OUT_BIN"
else
    echo "warning: neither oneios-tool nor ldid found; $OUT_BIN is unsigned" >&2
fi

echo "built: $OUT_BIN"
