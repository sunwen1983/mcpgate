#!/bin/sh
# Single-Machine entrypoint for mcpgate Cloud (M1).
# Launches:
#   1. echo-backend on loopback only (127.0.0.1:9000) for one-click demo servers
#   2. mcpgate gateway in cloud mode (:8080; /admin/tenants/* stays loopback-only)
#   3. cloud control plane (:8081) sharing the SQLite tenant store
set -eu

DB_PATH="${MGK_DB_PATH:-/data/tenants.db}"
mkdir -p "$(dirname "$DB_PATH")"

ECHO_PID=""
GW_PID=""
CLOUD_PID=""

cleanup() {
    for pid in "$CLOUD_PID" "$GW_PID" "$ECHO_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
}

trap 'cleanup; exit 0' INT TERM

# 1. Loopback-only echo backend for one-click demo-echo servers (never public).
/app/echo-backend -http 127.0.0.1:9000 &
ECHO_PID=$!

# 2. Cloud-mode MCP gateway (:8080).
/app/mcpgate -config /app/cloud-gateway.yaml -cloud "$DB_PATH" &
GW_PID=$!

# 3. Cloud control plane (:8081).
/app/cloud \
    -db "$DB_PATH" \
    -addr :8081 \
    -gateway-poke-url http://127.0.0.1:8080/admin/tenants/reload \
    -gateway-health-url http://127.0.0.1:8080/admin/tenants/health &
CLOUD_PID=$!

# Supervise all three processes: if any exits unexpectedly, terminate the
# others and exit non-zero so Fly.io restarts the Machine cleanly.
while kill -0 "$ECHO_PID" 2>/dev/null \
   && kill -0 "$GW_PID" 2>/dev/null \
   && kill -0 "$CLOUD_PID" 2>/dev/null; do
    sleep 1 &
    wait $! || true
done

cleanup
exit 1
