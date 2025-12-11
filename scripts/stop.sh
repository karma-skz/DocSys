#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

pids=()
if [[ -f run/nm.pid ]]; then pids+=("$(cat run/nm.pid || true)"); fi
if [[ -f run/ss.pid ]]; then pids+=("$(cat run/ss.pid || true)"); fi

# Fall back to pgrep if pidfiles missing
mapfile -t found < <(pgrep -f "./build/nm|./build/ss" || true)
for pid in "${found[@]:-}"; do pids+=("$pid"); done

# Kill unique PIDs
uniq_pids=$(printf '%s\n' "${pids[@]}" | grep -E '^[0-9]+$' | sort -u)
if [[ -n "${uniq_pids}" ]]; then
  echo "$uniq_pids" | xargs -r kill -TERM || true
  sleep 0.2
  echo "$uniq_pids" | xargs -r kill -KILL || true
fi

rm -f run/nm.pid run/ss.pid
