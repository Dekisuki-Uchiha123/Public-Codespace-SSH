#!/usr/bin/env bash
# Public Codespace SSH — change the console password.
# Restart the server afterwards so existing sessions are ended.
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required but was not found on PATH." >&2
  exit 1
fi

exec python3 ./server.py --set-password "$@"
