#!/bin/bash
# =============================================================================
# Certificate Generation for Approach A: Mutual TLS (mTLS)
#
# Creates a self-signed CA, then uses it to sign both a server certificate
# and a client certificate. Both sides trust the same CA, enabling mutual
# authentication.
#
# Key parameters:
#   - CA:     RSA-4096, valid 10 years (long-lived root of trust)
#   - Server: RSA-2048, valid 1 year, SAN=localhost,127.0.0.1
#   - Client: RSA-2048, valid 1 year, CN=client
#
# Usage: bash generate_certs.sh
# =============================================================================

set -euo pipefail

CERTS_DIR="$(dirname "$0")/certs"
mkdir -p "$CERTS_DIR"

echo "============================================"
echo "  Generating mTLS Certificates"
echo "============================================"

# --- 1. Certificate Authority (CA) ---
echo ""
echo "[1/3] Creating Certificate Authority..."
openssl genrsa -out "$CERTS_DIR/ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes \
    -key "$CERTS_DIR/ca.key" \
    -sha256 \
    -days 3650 \
    -out "$CERTS_DIR/ca.crt" \
    -subj "/C=US/ST=California/O=SecureTransfer/CN=SecureTransfer-CA"

echo "  ✓ CA key:  $CERTS_DIR/ca.key"
echo "  ✓ CA cert: $CERTS_DIR/ca.crt"

# --- 2. Server Certificate ---
echo ""
echo "[2/3] Creating Server Certificate..."

# Create server config with SAN (Subject Alternative Name)
# This is critical: without SAN, hostname verification will fail
cat > "$CERTS_DIR/server.cnf" << 'EOF'
[req]
default_bits = 2048
prompt = no
distinguished_name = dn
req_extensions = v3_req

[dn]
C = US
ST = California
O = SecureTransfer
CN = localhost

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

openssl genrsa -out "$CERTS_DIR/server.key" 2048 2>/dev/null
openssl req -new \
    -key "$CERTS_DIR/server.key" \
    -out "$CERTS_DIR/server.csr" \
    -config "$CERTS_DIR/server.cnf"

# Sign with CA, preserving SAN extensions
openssl x509 -req \
    -in "$CERTS_DIR/server.csr" \
    -CA "$CERTS_DIR/ca.crt" \
    -CAkey "$CERTS_DIR/ca.key" \
    -CAcreateserial \
    -out "$CERTS_DIR/server.crt" \
    -days 365 \
    -sha256 \
    -extensions v3_req \
    -extfile "$CERTS_DIR/server.cnf" 2>/dev/null

echo "  ✓ Server key:  $CERTS_DIR/server.key"
echo "  ✓ Server cert: $CERTS_DIR/server.crt"

# --- 3. Client Certificate ---
echo ""
echo "[3/3] Creating Client Certificate..."
openssl genrsa -out "$CERTS_DIR/client.key" 2048 2>/dev/null
openssl req -new \
    -key "$CERTS_DIR/client.key" \
    -out "$CERTS_DIR/client.csr" \
    -subj "/C=US/ST=California/O=SecureTransfer/CN=secure-client"

openssl x509 -req \
    -in "$CERTS_DIR/client.csr" \
    -CA "$CERTS_DIR/ca.crt" \
    -CAkey "$CERTS_DIR/ca.key" \
    -CAcreateserial \
    -out "$CERTS_DIR/client.crt" \
    -days 365 \
    -sha256 2>/dev/null

echo "  ✓ Client key:  $CERTS_DIR/client.key"
echo "  ✓ Client cert: $CERTS_DIR/client.crt"

# --- Cleanup CSR files ---
rm -f "$CERTS_DIR"/*.csr "$CERTS_DIR"/*.cnf "$CERTS_DIR"/*.srl

echo ""
echo "============================================"
echo "  All certificates generated successfully!"
echo "  Directory: $CERTS_DIR/"
echo "============================================"
echo ""
echo "Files created:"
ls -la "$CERTS_DIR/"
