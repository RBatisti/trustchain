#!/bin/bash
# Populates the TrustChain repository with test certificates.
# Prerequisites: openssl, curl — and all services running.
#
# Usage: ./scripts/populate-repository.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

RA_URL="http://localhost:8084"
REPO_URL="http://localhost:8082"
OUT_DIR="$ROOT_DIR/keys/test-users"

USERS=("Alice" "Bob" "Charlie" "Diana" "Eve")
REVOKE=("Bob" "Charlie")

GREEN='\033[0;32m' RED='\033[0;31m' YELLOW='\033[1;33m' NC='\033[0m'
ok()   { echo -e "    ${GREEN}OK${NC} — $*"; }
fail() { echo -e "    ${RED}FAIL${NC} — $*"; }
warn() { echo -e "    ${YELLOW}WARN${NC} — $*"; }

# Normalize serial to match Constants.toHexSerial() — exactly 32 lowercase hex chars.
# DER INTEGER encoding prepends a 00 byte when the MSB is set, making openssl print 34
# hex chars; strip that prefix. Serials whose MSB is clear are already 32 chars.
serial_from_cert() {
    local hex
    hex=$(openssl x509 -in "$1" -noout -serial \
        | cut -d= -f2 \
        | tr '[:upper:]' '[:lower:]')
    [ "${#hex}" -eq 34 ] && hex="${hex:2}"
    echo "$hex"
}

for cmd in openssl curl; do
    command -v "$cmd" &>/dev/null || { echo "Error: '$cmd' not found." >&2; exit 1; }
done

mkdir -p "$OUT_DIR"
declare -A SERIALS

# -----------------------------------------------------------------------
echo -e "\n=== Issuing certificates ===\n"

for USER in "${USERS[@]}"; do
    echo ">>> $USER"
    DIR="$OUT_DIR/$USER" && mkdir -p "$DIR"

    openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/private.key" 2>/dev/null
    openssl req -new -key "$DIR/private.key" -out "$DIR/request.csr" -subj "/CN=$USER" 2>/dev/null

    TMP=$(mktemp)
    CODE=$(curl -s -o "$TMP" -w "%{http_code}" \
        -X POST "$RA_URL/api/v1/ra/sign" \
        -H "Content-Type: text/plain" \
        --data-binary "@$DIR/request.csr")

    case "$CODE" in
        200) cp "$TMP" "$DIR/certificate.pem"
             SERIALS[$USER]=$(serial_from_cert "$DIR/certificate.pem")
             ok "serial: ${SERIALS[$USER]}" ;;
        409) warn "skipped — active certificate already exists" ;;
          *) fail "HTTP $CODE: $(cat "$TMP")" ;;
    esac
    rm -f "$TMP"
done

# -----------------------------------------------------------------------
echo -e "\n=== Revoking certificates ===\n"

for USER in "${REVOKE[@]}"; do
    echo ">>> $USER"
    SERIAL="${SERIALS[$USER]:-}"
    [ -z "$SERIAL" ] && { warn "certificate not issued in this run, skipping"; continue; }

    TMP=$(mktemp)
    CODE=$(curl -s -o "$TMP" -w "%{http_code}" \
        -X PATCH "$REPO_URL/api/v1/repository/certificates/$SERIAL/revoke" \
        -H "Content-Type: application/json" \
        -d '{"reason": 0}')

    [ "$CODE" = "200" ] && ok "revoked (serial: $SERIAL)" || fail "HTTP $CODE: $(cat "$TMP")"
    rm -f "$TMP"
done

# -----------------------------------------------------------------------
echo -e "\n=== Summary ===\n"
echo "  Issued  : ${!SERIALS[*]}"
echo "  Revoked : ${REVOKE[*]}"
echo ""
echo "  Keys and certs saved under: $OUT_DIR/"
echo ""
echo "  To test user-initiated revocation:"
echo "    1. POST $RA_URL/api/v1/ra/revoke/challenge  { \"serialNumber\": \"<serial>\" }"
echo "    2. echo -n '<challenge>' | openssl dgst -sha256 -sign $OUT_DIR/<User>/private.key | base64"
echo "    3. POST $RA_URL/api/v1/ra/revoke/confirm    { \"serialNumber\": \"...\", \"challenge\": \"...\", \"signature\": \"...\" }"
