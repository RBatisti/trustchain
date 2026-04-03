#!/usr/bin/env bash
# sign.sh
# Signs a document using CMS/PKCS#7 (SHA-256) and writes a .p7s file.
#
# Usage:
#   ./scripts/sign.sh <document> <certificate.pem> <private.key> [output.p7s]
#
# Arguments:
#   document        File to sign
#   certificate.pem Signer's certificate (PEM)
#   private.key     Signer's private key  (PEM)
#   output.p7s      Output path (default: <document>.p7s)
#
# Example:
#   ./scripts/sign.sh contract.pdf keys/test-users/Alice/certificate.pem \
#       keys/test-users/Alice/private.key contract.p7s

set -euo pipefail

# ── Colors ───────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

error() { echo -e "${RED}[ERROR]${RESET} $*" >&2; exit 1; }

# ── Args ─────────────────────────────────────────────────────────────────────
[ $# -lt 3 ] && {
  echo "Usage: $0 <document> <certificate.pem> <private.key> [output.p7s]"
  exit 1
}

DOCUMENT="$1"
CERTIFICATE="$2"
PRIVATE_KEY="$3"
OUTPUT="${4:-${DOCUMENT}.p7s}"

[ -f "$DOCUMENT" ]    || error "Document not found: $DOCUMENT"
[ -f "$CERTIFICATE" ] || error "Certificate not found: $CERTIFICATE"
[ -f "$PRIVATE_KEY" ] || error "Private key not found: $PRIVATE_KEY"

# ── Sign ─────────────────────────────────────────────────────────────────────
echo -e "${BOLD}TrustChain — Sign${RESET}"
echo -e "  Document    : $DOCUMENT"
echo -e "  Certificate : $CERTIFICATE"
echo -e "  Output      : $OUTPUT"
echo ""

if openssl cms -sign \
    -in "$DOCUMENT" \
    -signer "$CERTIFICATE" \
    -inkey "$PRIVATE_KEY" \
    -out "$OUTPUT" \
    -outform DER \
    -nodetach \
    -md sha256 \
    2>/dev/null; then
  echo -e "  ${GREEN}${BOLD}Signed successfully${RESET} — $(wc -c < "$OUTPUT") bytes written to $OUTPUT"
else
  error "openssl cms sign failed."
fi
