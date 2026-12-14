#!/usr/bin/env bash
# Public Codespace SSH — stop a background server started with ./start.sh --background
set -euo pipefail

STATE_DIR="${PCS_STATE_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/public-codespace-ssh}"
PID_FILE="$STATE_DIR/server.pid"

if [ ! -f "$PID_FILE" ]; then
  echo "No background server recorded ($PID_FILE not found)."
  exit 0
fi

PID="$(cat "$PID_FILE" 2>/dev/null || true)"
if [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
  echo "Recorded process is not running; cleaning up PID file."
  rm -f "$PID_FILE"
  exit 0
fi

kill -TERM "$PID" 2>/dev/null || true
for _ in $(seq 1 50); do
  if ! kill -0 "$PID" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "Stopped (pid $PID)."
    exit 0
  fi
  sleep 0.1
done

kill -KILL "$PID" 2>/dev/null || true
rm -f "$PID_FILE"
echo "Force-stopped (pid $PID)."
