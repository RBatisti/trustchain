#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PIDS_FILE="$ROOT_DIR/.pids"

info()  { echo "[INFO]  $*"; }
warn()  { echo "[WARN]  $*"; }

# ─── Stop microservices ───────────────────────────────────────────────────────

if [ -f "$PIDS_FILE" ]; then
  while IFS=: read -r name pid; do
    if kill -0 "$pid" 2>/dev/null; then
      info "Stopping $name (PID $pid)..."
      kill "$pid"
    fi
  done < "$PIDS_FILE"
  rm -f "$PIDS_FILE"
fi

sleep 2
pkill -9 -f 'trustchain.*\.jar' 2>/dev/null || true

# ─── Drop database tables ─────────────────────────────────────────────────────

cd "$ROOT_DIR"

if docker ps --format '{{.Names}}' | grep -q 'trustchain-postgres-repo'; then
  info "Dropping database tables..."
  docker exec trustchain-postgres-repo psql \
    -U admin -d repository_db \
    -c "DROP TABLE IF EXISTS crls CASCADE; DROP TABLE IF EXISTS certificates CASCADE;" \
    -q
  info "Tables dropped."
fi

# ─── Remove containers, volumes and network ──────────────────────────────────

info "Removing Docker containers, volumes and network..."
docker compose down -v --remove-orphans

# ─── Delete generated key and certificate directories ────────────────────────

info "Deleting generated key/certificate directories..."
rm -rf "$ROOT_DIR/keys"

# ─── Delete logs ─────────────────────────────────────────────────────────────

info "Deleting logs..."
rm -rf "$ROOT_DIR/logs"

echo ""
echo "══════════════════════════════════════════"
echo "  Environment fully reset."
echo "  Run ./scripts/start.sh to bootstrap from scratch."
echo "══════════════════════════════════════════"
