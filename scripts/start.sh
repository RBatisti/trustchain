#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PIDS_FILE="$ROOT_DIR/.pids"
LOGS_DIR="$ROOT_DIR/logs"

# ─── Utilities ───────────────────────────────────────────────────────────────

info()  { echo "[INFO]  $*"; }
error() { echo "[ERROR] $*" >&2; exit 1; }

find_jar() {
  local module=$1
  local jar
  jar=$(ls "$ROOT_DIR/$module/target/$module-"*.jar 2>/dev/null \
        | grep -v 'sources\|javadoc\|tests' | head -1)
  [ -n "$jar" ] || error "JAR not found for $module. Did the build succeed?"
  echo "$jar"
}

# Checks TCP connectivity — safe under set -e because it runs in a subshell used as an if-condition.
port_is_open() {
  local port=$1
  (echo > /dev/tcp/localhost/"$port") 2>/dev/null
}

wait_for_port() {
  local name=$1 port=$2 timeout=${3:-90}
  local elapsed=0
  info "Waiting for $name (port $port)..."
  while [ $elapsed -lt $timeout ]; do
    if port_is_open "$port"; then
      info "$name is ready."
      return 0
    fi
    sleep 2; elapsed=$((elapsed + 2))
  done
  error "$name did not open port $port within ${timeout}s — check logs/$name.log"
}

wait_for_intermediary_bootstrap() {
  local timeout=120 elapsed=0
  info "Waiting for Intermediary CA to finish bootstrap..."
  while [ $elapsed -lt $timeout ]; do
    local code
    # || true: prevents set -e from killing the script when curl can't connect
    code=$(curl -s -o /dev/null -w "%{http_code}" \
      -X POST "http://localhost:8081/sign" \
      -H "Content-Type: text/plain" --data "" 2>/dev/null) || true
    # 400 = up + bootstrapped (rejects empty body); 503 = not yet bootstrapped
    if [ -n "$code" ] && [ "$code" != "000" ] && [ "$code" != "503" ]; then
      info "Intermediary CA is fully bootstrapped (HTTP $code)."
      return 0
    fi
    sleep 3; elapsed=$((elapsed + 3))
  done
  error "Intermediary CA did not complete bootstrap within ${timeout}s — check logs/intermediary-ca.log"
}

start_service() {
  local name=$1 jar=$2 port=$3
  info "Starting $name..."
  # nohup + disown: process survives terminal close / script exit
  nohup java -jar "$jar" > "$LOGS_DIR/$name.log" 2>&1 &
  local pid=$!
  disown "$pid"
  echo "$name:$pid" >> "$PIDS_FILE"
  wait_for_port "$name" "$port"
}

# ─── Main ────────────────────────────────────────────────────────────────────

mkdir -p "$LOGS_DIR"
rm -f "$PIDS_FILE"

# 1. Build
info "Building project (skipping tests)..."
cd "$ROOT_DIR"
if [ -x "./mvnw" ]; then
  ./mvnw -q clean package -DskipTests
else
  mvn -q clean package -DskipTests
fi
info "Build complete."

# 2. Database
info "Starting PostgreSQL..."
docker compose up -d

info "Waiting for PostgreSQL..."
until docker exec trustchain-postgres-repo \
  pg_isready -U admin -d repository_db -q 2>/dev/null; do
  sleep 1
done
info "PostgreSQL is ready."

# 3. Repository
start_service "repository" "$(find_jar trustchain-repository)" 8082

# 4. Intermediary CA — starts first, waits to receive its certificate from Root CA
start_service "intermediary-ca" "$(find_jar trustchain-intermediary-ca)" 8081

# 5. Root CA — synchronous one-shot bootstrap, exits when done
info "Running Root CA bootstrap..."
nohup java -jar "$(find_jar trustchain-root-ca)" \
  > "$LOGS_DIR/root-ca.log" 2>&1 \
  && info "Root CA bootstrap complete." \
  || error "Root CA bootstrap failed — check logs/root-ca.log"

# 6. Intermediary CA must process the signed certificate it received
wait_for_intermediary_bootstrap

# 7. Registration Authority
start_service "ra" "$(find_jar trustchain-ra)" 8084

# 8. Validation
start_service "validation" "$(find_jar trustchain-validation)" 8085

# ─── Summary ─────────────────────────────────────────────────────────────────

echo ""
echo "══════════════════════════════════════════"
echo "  TrustChain PKI is running"
echo "══════════════════════════════════════════"
echo "  Repository:      http://localhost:8082"
echo "  Intermediary CA: http://localhost:8081"
echo "  RA:              http://localhost:8084"
echo "  Validation:      http://localhost:8085"
echo "  Logs dir:        $LOGS_DIR/"
echo "══════════════════════════════════════════"
