#!/usr/bin/env bash
# revoke.sh
# Revokes a certificate via the RA challenge-response protocol.
# The certificate owner proves ownership by signing the challenge
# with their private key.
#
# Usage:
#   ./scripts/revoke.sh <certificate.pem> <private.key>
#   ./scripts/revoke.sh <serial-hex>      <private.key>
#
# Examples:
#   ./scripts/revoke.sh keys/test-users/Alice/certificate.pem \
#       keys/test-users/Alice/private.key
#
#   ./scripts/revoke.sh cd054f1c6bc1adfa6bbba67da22b7be7 \
#       keys/test-users/Alice/private.key

set -euo pipefail

RA_URL="http://localhost:8084"

# ── Colors ───────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

info()  { echo -e "  ${CYAN}$*${RESET}"; }
ok()    { echo -e "  ${GREEN}${BOLD}$*${RESET}"; }
error() { echo -e "  ${RED}[ERROR]${RESET} $*" >&2; exit 1; }

json_get() {
  local key="$1" json="$2"
  echo "$json" | grep -o "\"${key}\":[^,}]*" | head -1 | sed 's/^"[^"]*":\s*//' | tr -d '"'
}

# ── Args ─────────────────────────────────────────────────────────────────────
[ $# -lt 2 ] && {
  echo "Usage: $0 <certificate.pem | serial-hex> <private.key>"
  exit 1
}

CERT_OR_SERIAL="$1"
PRIVATE_KEY="$2"

[ -f "$PRIVATE_KEY" ] || error "Private key not found: $PRIVATE_KEY"

# ── Resolve serial ───────────────────────────────────────────────────────────
if [ -f "$CERT_OR_SERIAL" ]; then
  hex=$(openssl x509 -in "$CERT_OR_SERIAL" -noout -serial \
      | cut -d= -f2 | tr '[:upper:]' '[:lower:]')
  [ "${#hex}" -eq 34 ] && hex="${hex:2}"
  SERIAL="$hex"
  CERT_LABEL="$CERT_OR_SERIAL"
else
  SERIAL="$CERT_OR_SERIAL"
  CERT_LABEL="(serial provided directly)"
fi

echo -e "${BOLD}TrustChain — Revoke${RESET}"
echo -e "  Certificate : $CERT_LABEL"
echo -e "  Serial      : $SERIAL"
echo -e "  RA          : $RA_URL"
echo ""

# ── Step 1: request challenge ─────────────────────────────────────────────────
info "Step 1/3 — Requesting challenge..."

response=$(curl -s -w "\n%{http_code}" \
  -X POST "$RA_URL/api/v1/ra/revoke/challenge" \
  -H "Content-Type: application/json" \
  -d "{\"serialNumber\":\"$SERIAL\"}")

body=$(echo "$response" | head -n -1)
code=$(echo "$response" | tail -n 1)

[ "$code" = "200" ] || error "Challenge request failed (HTTP $code): $body"

CHALLENGE=$(json_get "challenge" "$body")
[ -n "$CHALLENGE" ] || error "Empty challenge received."

info "  Challenge   : $CHALLENGE"

# ── Step 2: sign challenge ────────────────────────────────────────────────────
info "Step 2/3 — Signing challenge..."

SIG=$(echo -n "$CHALLENGE" \
  | openssl dgst -sha256 -sign "$PRIVATE_KEY" \
  | base64 -w0)

# ── Step 3: confirm revocation ────────────────────────────────────────────────
info "Step 3/3 — Confirming revocation..."

response=$(curl -s -w "\n%{http_code}" \
  -X POST "$RA_URL/api/v1/ra/revoke/confirm" \
  -H "Content-Type: application/json" \
  -d "{\"serialNumber\":\"$SERIAL\",\"challenge\":\"$CHALLENGE\",\"signature\":\"$SIG\"}")

body=$(echo "$response" | head -n -1)
code=$(echo "$response" | tail -n 1)

echo ""
if [ "$code" = "200" ]; then
  ok "Certificate revoked successfully."
  echo -e "  Serial : $SERIAL"
else
  error "Revocation failed (HTTP $code): $body"
fi
