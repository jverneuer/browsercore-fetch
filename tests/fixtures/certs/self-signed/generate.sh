#!/usr/bin/env bash
#
# Reproducible throwaway certificate fixture for the default-verification
# tests (tests/default-verification.test.ts): a SELF-SIGNED server leaf that
# is its own issuer and is NOT signed by any anchored CA.
#
#   leaf.pem / leaf-key.pem   CN=self-signed.test, SAN IP:127.0.0.1 +
#                             DNS:localhost — the hostname matches, the chain
#                             does not (no anchor issues it).
#
# 100-year validity so the fixture never expires mid-test-run.

set -euo pipefail

OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
if [ ! -x "$OPENSSL" ]; then
    echo "error: openssl not found at $OPENSSL (override with OPENSSL=...)" >&2
    exit 1
fi

DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/ext.cnf" <<'EXT_EOF'
[ v3_self_signed_leaf ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
EXT_EOF

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/leaf-key.pem" -out "$DIR/leaf.pem" \
    -subj "/CN=self-signed.test" -days 36500 -set_serial 7200 \
    -config "$TMP/ext.cnf" -extensions v3_self_signed_leaf -sha256 >/dev/null 2>&1

"$OPENSSL" x509 -in "$DIR/leaf.pem" -noout -subject -issuer
