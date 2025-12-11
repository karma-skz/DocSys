#!/usr/bin/env bash
set -euo pipefail
set -x

# Self-contained test harness for WRITE semantics (punctuation preserved, no truncation)

ROOT_DIR="$(cd "$(dirname "$0")"/.. && pwd)"
cd "$ROOT_DIR"

NM_PORT=${NM_PORT:-9501}
SS_PORT1=${SS_PORT1:-9111}
SS_PORT2=${SS_PORT2:-9112}
RUN_DIR="$ROOT_DIR/run/write_sem"
NM_DIR="$RUN_DIR/nm"
SS1_DIR="$RUN_DIR/ss1"
SS2_DIR="$RUN_DIR/ss2"

mkdir -p "$NM_DIR" "$SS1_DIR" "$SS2_DIR"

wait_port() {
  local port=$1
  for i in {1..50}; do
    if ss -ltn | awk '{print $4}' | grep -q ":$port$"; then      return 0
    fi
    sleep 0.1
  done
  echo "Timeout waiting for port $port" >&2
  return 1
}

start_nm() {
  # free potential listeners on NM ports
  kill_port "$NM_PORT" || true
  kill_port $((NM_PORT+1)) || true
  ( cd "$NM_DIR" && SS_ADDR=127.0.0.1:$SS_PORT1 REPLICA_ADDR=127.0.0.1:$SS_PORT2 "$ROOT_DIR/build/nm" "$NM_PORT" > "$RUN_DIR/nm.log" 2>&1 & echo $! > "$RUN_DIR/nm.pid" )
  wait_port "$NM_PORT"
  wait_port $((NM_PORT+1))
}

start_ss() {
  # free potential listeners on SS ports
  kill_port "$SS_PORT1" || true
  kill_port "$SS_PORT2" || true
  ( cd "$SS1_DIR" && NM_PORT=$NM_PORT "$ROOT_DIR/build/ss" "$SS_PORT1" > "$RUN_DIR/ss1.log" 2>&1 & echo $! > "$RUN_DIR/ss1.pid" )
  ( cd "$SS2_DIR" && NM_PORT=$NM_PORT "$ROOT_DIR/build/ss" "$SS_PORT2" > "$RUN_DIR/ss2.log" 2>&1 & echo $! > "$RUN_DIR/ss2.pid" )
  wait_port "$SS_PORT1"
  wait_port "$SS_PORT2"
}

stop_all() {
  set +e
  for f in "$RUN_DIR/ss1.pid" "$RUN_DIR/ss2.pid" "$RUN_DIR/nm.pid"; do
    if [[ -f "$f" ]]; then
      kill "$(cat "$f")" 2>/dev/null || true
      rm -f "$f"
    fi
  done
  set -e
}

cleanup() {
  stop_all
}
trap cleanup EXIT

echo "[1/5] Building..."
make -j4 >/dev/null

echo "[2/5] Starting NM:$NM_PORT and SS:$SS_PORT1,$SS_PORT2 under $RUN_DIR"
stop_all || true
kill_port() {
  local port=$1
  local pids
  pids=$(lsof -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)
  if [[ -n "${pids:-}" ]]; then
    kill $pids 2>/dev/null || true
    sleep 0.2
  fi
}
start_ss
start_nm

PASS=0
FAIL=0

assert_contains() {
  local hay=$1
  local needle=$2
  local title=$3
  if grep -Fq "$needle" <<<"$hay"; then
    echo "[PASS] $title"
    PASS=$((PASS+1))
  else
    echo "[FAIL] $title"
    echo "  expected substring: $needle"
    echo "  got: $hay"
    FAIL=$((FAIL+1))
  fi
}

echo "[3/5] Running WRITE tests..."

# Fresh doc
cli() { CLI_PRETTY=0 NM_PORT=$NM_PORT "$ROOT_DIR/build/cli" --user alice "$@"; }

cli CREATE wtest.txt >/dev/null || true

# 1) Punctuation mid-line preserved
{
  printf "0 hello hellooo. HI\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 0 >/dev/null

out=$(cli READ wtest.txt)
assert_contains "$out" "hello hellooo. HI" "punctuation preserved in-line"

# 2) Start second sentence (previous ends with punctuation)
{
  printf "0 Second\n"
  printf "1 line\n"
  printf "2 here.\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 1 >/dev/null

out=$(cli READ wtest.txt)
assert_contains "$out" "hello hellooo. HI Second line here." "append new sentence after delimiter"

# 3) Insert at non-zero word index within sentence 1
{
  printf "1 really\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 1 >/dev/null

out=$(cli READ wtest.txt)
assert_contains "$out" "Second really line here." "insert at index within sentence"

# 4) Long multi-token append in a single line
{
  printf "5 this is a very long sequence of tokens being appended without truncation.\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 0 >/dev/null

out=$(cli READ wtest.txt)
assert_contains "$out" "very long sequence of tokens" "long multi-token line applied"

# 5) Non-period delimiters allow starting next sentence
{
  printf "5 Wow!\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 1 >/dev/null

{
  printf "0 Can we start another? Yes.\n"
  printf "ETIRW\n"
} | cli WRITE wtest.txt 2 >/dev/null

out=$(cli READ wtest.txt)
assert_contains "$out" "Can we start another? Yes." "exclamation/question delimiters respected for append"

echo "[4/5] Summary: PASS=$PASS FAIL=$FAIL"

if [[ $FAIL -eq 0 ]]; then
  echo "All WRITE tests passed."
  exit 0
else
  echo "Some WRITE tests failed. See logs under $RUN_DIR/*.log"
  exit 1
fi
