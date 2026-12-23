#!/usr/bin/env bash
# Start the server with the keys from .env. Point your MCP client at this file.
#
# Why it exists: server.py reads only the process environment, and variables in
# a Windows client's "env" block do not cross wsl.exe unless WSLENV lists them.
# This keeps the keys in one place inside WSL.
#
# Nothing here may write to stdout: that stream is the MCP protocol.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

if [[ -f .env ]]; then
  if [[ -n "$(find .env -perm /077)" ]]; then
    echo "[run-server] WARNING: .env is readable by others. Run: chmod 600 .env" >&2
  fi
  # Parsed, not sourced, so a value can never run as shell code.
  # \r is stripped because Windows editors save CRLF line endings.
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      name="${BASH_REMATCH[1]}" value="${BASH_REMATCH[2]}"
      if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
      # A variable the client already set wins; an empty line in .env is ignored.
      if [[ -n "$value" && -z "${!name:-}" ]]; then export "$name=$value"; fi
    fi
  done < .env
fi

exec .venv/bin/python server.py "$@"
