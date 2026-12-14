#!/usr/bin/env bash
# Public Codespace SSH — one-command launcher.
#
# Usage:
#   ./start.sh                  # asks for a password on first run, then serves
#   ./start.sh --background     # start detached (logs to the state directory)
#   ./start.sh --port 8022      # listen on a different port (default 2222)
#   ./start.sh --help
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required but was not found on PATH." >&2
  exit 1
fi

exec python3 ./server.py "$@"
