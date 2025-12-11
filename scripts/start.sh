#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p run

# Ensure built
make -s all

# Stop any incumbents
"$(pwd)/scripts/stop.sh" || true

# Auto-detect public IP for remote access (fallback to 127.0.0.1 for local-only)
PUBLIC_IP=$(hostname -I 2>/dev/null | awk '{print $1}' | grep -v '^$' || echo "127.0.0.1")
echo "Detected IP: $PUBLIC_IP"

# Start NM with SS_ADDR pointing to the SS port we will use (9100 by default)
# This keeps NM's default primary in sync with the SS we launch below.
( SS_ADDR="${PUBLIC_IP}:9100" ./build/nm > run/nm.log 2>&1 & echo $! > run/nm.pid )
# Wait for NM ports
for _ in {1..20}; do
  if ss -ltnp 2>/dev/null | grep -qE ':9000|:9001'; then break; fi
  sleep 0.1
done

# Start SS with public IP so it registers correctly (will register with NM on 9000 by default)
( NM_PORT=9000 SS_PUBLIC_IP="${PUBLIC_IP}" ./build/ss > run/ss.log 2>&1 & echo $! > run/ss.pid )
for _ in {1..20}; do
  if ss -ltnp 2>/dev/null | grep -qE ':9100'; then break; fi
  sleep 0.1
done

echo "NM pid: $(cat run/nm.pid 2>/dev/null || echo '?') (SS_ADDR=${PUBLIC_IP}:9100)"
echo "SS pid: $(cat run/ss.pid 2>/dev/null || echo '?') (port 9100, public IP: ${PUBLIC_IP})"
