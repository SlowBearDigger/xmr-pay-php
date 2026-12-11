#!/bin/sh
# Build against the same PHP ABI used by the application.
set -eu
: "${MONERO_SOURCE:?Set MONERO_SOURCE to the pinned Monero tree}"
: "${MX25519_SOURCE:?Set MX25519_SOURCE to its mx25519 checkout}"
: "${MX25519_LIB:?Set MX25519_LIB to the shared library directory}"
: "${SODIUM_LINK:=-lsodium}"
: "${CC:=cc}"
crypto="$MONERO_SOURCE/src/crypto"
"$CC" -O2 -DNDEBUG -fPIC -fvisibility=hidden -shared -DMX25519_SHARED $(php-config --includes) \
    -I"$crypto" -I"$MONERO_SOURCE/contrib/epee/include" -I"$MX25519_SOURCE/include" \
    "$(dirname "$0")/receiver.c" "$crypto/crypto-ops.c" "$crypto/crypto-ops-data.c" \
    -L"$MX25519_LIB" -lmx25519 "$SODIUM_LINK" -o "${1:-xmrpay_receiver.so}"
