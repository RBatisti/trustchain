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
    else
      warn "$name (PID $pid) was not running."
    fi
  done < "$PIDS_FILE"
  rm -f "$PIDS_FILE"
else
  warn "No .pids file found — services may not have been started with start.sh."
fi

# Give processes a moment to shut down gracefully
sleep 2

# Force-kill any survivors (safety net)
if [ -n "$(pgrep -f 'trustchain.*\.jar' 2>/dev/null || true)" ]; then
  info "Force-killing remaining trustchain processes..."
  pkill -9 -f 'trustchain.*\.jar' 2>/dev/null || true
fi

# ─── Stop database ────────────────────────────────────────────────────────────

info "Stopping PostgreSQL container..."
cd "$ROOT_DIR"
docker compose stop

info "All services stopped."
