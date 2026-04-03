#!/usr/bin/env bash
# verify.sh
# Verifies one or more CMS/PKCS#7 signed files (.p7s) against the
# TrustChain validation service.
#
# Usage:
#   ./scripts/verify.sh <file.p7s> [file2.p7s ...]
#
# Examples:
#   ./scripts/verify.sh contract.p7s
#   ./scripts/verify.sh signatures/*.p7s

set -euo pipefail

VALIDATION_URL="http://localhost:8085/api/v1/validation/verify"

# ── Colors ───────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Args ─────────────────────────────────────────────────────────────────────
[ $# -lt 1 ] && {
  echo "Usage: $0 <file.p7s> [file2.p7s ...]"
  exit 1
}

json_get() {
  local key="$1" json="$2"
  echo "$json" | grep -o "\"${key}\":[^,}]*" | head -1 | sed 's/^"[^"]*":\s*//' | tr -d '"'
}

echo -e "${BOLD}TrustChain — Verify${RESET}"
echo -e "Endpoint : $VALIDATION_URL"
echo ""

pass=0
fail=0
errors=0

# ── Main loop ────────────────────────────────────────────────────────────────
for sig_file in "$@"; do
  label=$(basename "$sig_file")
  echo -e "${CYAN}── $label ──────────────────────────────────────────────────${RESET}"

  if [ ! -f "$sig_file" ]; then
    echo -e "  ${RED}SKIP${RESET} — file not found: $sig_file"
    (( errors++ )) || true
    echo ""
    continue
  fi

  echo -e "  File       : $sig_file ($(wc -c < "$sig_file") bytes)"

  http_response=$(curl -s -w "\n%{http_code}" \
    -X POST "$VALIDATION_URL" \
    -F "file=@${sig_file}" \
    2>/dev/null)

  http_body=$(echo "$http_response" | head -n -1)
  http_code=$(echo "$http_response" | tail -n 1)

  if [[ "$http_code" != "200" ]]; then
    echo -e "  ${RED}HTTP $http_code${RESET} — unexpected response"
    echo -e "  Body: $http_body"
    (( errors++ )) || true
    echo ""
    continue
  fi

  result=$(json_get "result" "$http_body")
  message=$(json_get "message" "$http_body")
  signer=$(json_get "signerSubjectDn" "$http_body")
  signing_time=$(json_get "signingTime" "$http_body")

  echo -e "  Signer     : $signer"
  echo -e "  Signed at  : $signing_time"
  echo -e "  Message    : $message"

  case "$result" in
    VALID)
      echo -e "  Result     : ${GREEN}${BOLD}$result${RESET}"
      (( pass++ )) || true
      ;;
    "")
      echo -e "  Result     : ${RED}${BOLD}(empty)${RESET}"
      (( errors++ )) || true
      ;;
    *)
      echo -e "  Result     : ${YELLOW}${BOLD}$result${RESET}"
      (( fail++ )) || true
      ;;
  esac

  echo ""
done

# ── Summary ──────────────────────────────────────────────────────────────────
total=$(( pass + fail + errors ))
echo -e "${BOLD}Results: ${pass}/${total} valid${RESET}  (${fail} invalid, ${errors} errors)"

if (( fail > 0 || errors > 0 )); then
  exit 1
fi
