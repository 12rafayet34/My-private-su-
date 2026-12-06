#!/usr/bin/env bash
# Print KernelSU's KSU_EXPECTED_SIZE and KSU_EXPECTED_HASH for a signing key.
#
# The kernel module only "crowns" the manager (sets ksu_manager_appid) after
# verifying the manager APK's v2 signing certificate against these two values.
# If they don't match, the manager is never recognized and every su request is
# denied with EPERM. Run this against the same keystore/alias used to sign the
# manager APK, then make sure kernel/Kbuild has:
#
#   KSU_EXPECTED_SIZE ?= <size>
#   KSU_EXPECTED_HASH ?= <hash>
#
# Usage:
#   scripts/ksu-sign-hash.sh <keystore> <alias>
#
# Environment:
#   KEYSTORE_PASSWORD  (or KEY_PASSWORD) may be needed by keytool.

set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <keystore> <alias>" >&2
    exit 2
fi

KEYSTORE="$1"
ALIAS="$2"
STORE_PASS="${KEYSTORE_PASSWORD:-${KEY_PASSWORD:-}}"

CERT="$(mktemp --suffix=.der)"
trap 'rm -f "$CERT"' EXIT

if [ -n "$STORE_PASS" ]; then
    keytool -exportcert -alias "$ALIAS" -keystore "$KEYSTORE" \
        -storepass "$STORE_PASS" -file "$CERT" >/dev/null 2>&1
else
    keytool -exportcert -alias "$ALIAS" -keystore "$KEYSTORE" \
        -file "$CERT" >/dev/null 2>&1
fi

SIZE_DEC=$(stat -c%s "$CERT")
SIZE_HEX=$(printf '0x%04x' "$SIZE_DEC")
HASH=$(sha256sum "$CERT" | awk '{print $1}')

echo "KSU_EXPECTED_SIZE ?= $SIZE_HEX"
echo "KSU_EXPECTED_HASH ?= $HASH"
