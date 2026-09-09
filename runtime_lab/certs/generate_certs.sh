#!/usr/bin/env bash
# Generates the two self-signed lab certificates used by runtime_lab's TLS
# services. Deliberately two different key types (RSA vs EC) so regenerating
# either one produces a real, observable KEY_TYPE_CHANGED/CERTIFICATE_CHANGED
# drift event -- see runtime_lab/README.md.
#
# These certs have no real-world trust value. Re-run this script any time to
# rotate a cert (e.g. to demonstrate drift); the output is gitignored.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLS12_DIR="$SCRIPT_DIR/tls12"
TLS13_DIR="$SCRIPT_DIR/tls13"

mkdir -p "$TLS12_DIR" "$TLS13_DIR"

echo "Generating RSA 2048 self-signed certificate for tls12-service..."
openssl req -x509 -nodes -newkey rsa:2048 \
    -keyout "$TLS12_DIR/server.key" \
    -out "$TLS12_DIR/server.crt" \
    -days 825 \
    -subj "/CN=tls12-service.ecdat.local" \
    -addext "subjectAltName=DNS:tls12-service.ecdat.local,DNS:localhost"

echo "Generating EC (P-256) self-signed certificate for tls13-service..."
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$TLS13_DIR/server.key" \
    -out "$TLS13_DIR/server.crt" \
    -days 825 \
    -subj "/CN=tls13-service.ecdat.local" \
    -addext "subjectAltName=DNS:tls13-service.ecdat.local,DNS:localhost"

chmod 600 "$TLS12_DIR/server.key" "$TLS13_DIR/server.key"

echo
echo "Done. Certs written to:"
echo "  $TLS12_DIR/{server.crt,server.key}  (RSA 2048)"
echo "  $TLS13_DIR/{server.crt,server.key}  (EC P-256)"
