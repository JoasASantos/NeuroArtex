#!/bin/bash
set -e

echo "Starting NeuroArtex..."

# Schema and versioned migrations are embedded in the Go binary and applied
# automatically by the backend on startup (db.Open). There is no psql migration
# loop here: the backend is the single source of truth for the schema.

# Check installed tools
echo "Checking tools..."
for tool in nmap nuclei sqlmap hydra radare2 frida masscan ffuf gobuster subfinder httpx; do
    if command -v "$tool" &>/dev/null; then
        echo "  [✓] $tool"
    else
        echo "  [!] $tool not found"
    fi
done

# The backend must listen on all interfaces so the frontend (same container)
# and any port-mapped clients can reach it.
BACKEND_ADDR="${ARTEX_ADDR:-0.0.0.0:8787}"

# Start backend
/app/neuroartex --addr "$BACKEND_ADDR" &
BACKEND_PID=$!

# Start frontend. Its Next.js rewrite proxies /api/* to AUTOPENTEST_API
# (defaults to the in-container backend on 8787).
cd /app/web && NODE_ENV=production npx next start -p 3333 &
FRONTEND_PID=$!

echo ""
echo "NeuroArtex is running!"
echo "  Backend:  http://localhost:$BACKEND_ADDR"
echo "  Frontend: http://localhost:3333"
echo ""

# Wait for either process
wait $BACKEND_PID $FRONTEND_PID
