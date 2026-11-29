#!/usr/bin/env bash
#
# Reproducible throwaway certificate fixtures for the IP-literal end-to-end
# tests (tests/ip-literal.test.ts).
#
# Generates a self-signed CA + a server leaf carrying the iPAddress SANs the
# tests dial by literal:
#
#   ca.pem / ca.der / ca-key.pem   the trust anchor (raw DER for trustAnchors)
#   leaf.pem / leaf-key.pem        server leaf, CN NOT the literal — only SAN
#                                  matching can succeed:
#     IP:127.0.0.1                 the IPv4 loopback literal
#     IP:0:0:0:0:0:0:0:1           the IPv6 loopback literal
#     IP:::ffff:127.0.0.1          the IPv4-mapped form (16 octets)
#     DNS:localhost, DNS:local.test  the DNS-name control rows
#
# 100-year validity so the fixtures never expire mid-test-run.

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
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[ v3_leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,IP:0:0:0:0:0:0:0:1,IP:::ffff:127.0.0.1,DNS:localhost,DNS:local.test
EXT_EOF

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/ca-key.pem" -out "$DIR/ca.pem" \
    -subj "/CN=ip-literal-test-ca" -days 36500 -set_serial 7100 \
    -config "$TMP/ext.cnf" -extensions v3_ca -sha256 >/dev/null 2>&1
"$OPENSSL" req -new -newkey rsa:2048 -nodes \
    -keyout "$DIR/leaf-key.pem" -out "$DIR/leaf.csr" \
    -subj "/CN=not-the-literal.test" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$DIR/leaf.csr" \
    -CA "$DIR/ca.pem" -CAkey "$DIR/ca-key.pem" -set_serial 7101 \
    -days 36500 -extfile "$TMP/ext.cnf" -extensions v3_leaf \
    -out "$DIR/leaf.pem" -sha256 >/dev/null 2>&1
"$OPENSSL" x509 -in "$DIR/ca.pem" -outform der -out "$DIR/ca.der"
rm -f "$DIR/leaf.csr"

"$OPENSSL" verify -CAfile "$DIR/ca.pem" "$DIR/leaf.pem"
