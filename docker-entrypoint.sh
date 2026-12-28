#!/bin/bash
set -e

echo "Starting NeuroArtex..."

# Run migrations if postgres is available
if command -v psql &>/dev/null && [ -n "$DB_HOST" ]; then
    echo "Running database migrations..."
    for f in /app/memory/migrations/*.sql; do
        psql "postgresql://${DB_USER:-neuroartex}:${DB_PASS:-neuroartex}@${DB_HOST:-localhost}:${DB_PORT:-5432}/${DB_NAME:-neuroartex}" -f "$f" 2>/dev/null || true
    done
fi

# Check installed tools
echo "Checking tools..."
for tool in nmap nuclei sqlmap hydra radare2 frida masscan ffuf gobuster subfinder httpx; do
    if command -v "$tool" &>/dev/null; then
        echo "  [✓] $tool"
    else
        echo "  [!] $tool not found"
    fi
done

# Start backend
/app/neuroartex &
BACKEND_PID=$!

# Start frontend
cd /app/web && NODE_ENV=production npx next start -p 3333 &
FRONTEND_PID=$!

echo ""
echo "NeuroArtex is running!"
echo "  Backend:  http://localhost:8080"
echo "  Frontend: http://localhost:3333"
echo ""

# Wait for either process
wait $BACKEND_PID $FRONTEND_PID
