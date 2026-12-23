#!/usr/bin/env bash
# Check this machine and this checkout. Read-only apart from pytest temp files.
# Usage: ./scripts/wsl-check.sh
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
fails=0
ok()   { printf '  ok    %s\n' "$1"; }
warn() { printf '  warn  %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; fails=$((fails + 1)); }
run()  { local name="$1" out; shift; if out="$("$@" 2>&1)"; then ok "$name"; else bad "$name"; printf '%s\n' "$out" | tail -15 | sed 's/^/        /'; fi; }

echo "Environment"
if grep -qi microsoft /proc/version 2>/dev/null; then
  ok "WSL detected (${WSL_DISTRO_NAME:-unknown distro})"
  mode="$(wslinfo --networking-mode 2>/dev/null || true)"
  case "$mode" in
    mirrored) warn "networking is mirrored: 127.0.0.1 in WSL also reaches Windows services, so keep CYBERSEC_MCP_ALLOW_PRIVATE_TARGETS off" ;;
    "")       warn "could not read the networking mode" ;;
    *)        ok "networking mode: $mode" ;;
  esac
else
  warn "not running under WSL"
fi
case "$PWD" in /mnt/[a-z]/*) bad "repo is on the Windows drive; move it under ~/" ;; *) ok "repo is on the Linux filesystem" ;; esac
[[ "${CYBERSEC_MCP_ALLOW_PRIVATE_TARGETS:-0}" == 0 ]] && ok "private targets blocked" || warn "CYBERSEC_MCP_ALLOW_PRIVATE_TARGETS is set"

py=.venv/bin/python
if [[ ! -x $py ]]; then
  bad "no .venv: python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt"
  exit 1
fi
run "Python 3.11 or newer" "$py" -c 'import sys; assert sys.version_info >= (3, 11), sys.version'
ok "mcp SDK $("$py" -c 'from importlib.metadata import version; print(version("mcp"))' 2>/dev/null || echo missing)"

echo "Code"
run "tests" "$py" -m pytest
run "ruff" "$py" -m ruff check . --select E,F,W,B,S,ASYNC --ignore E501,S101
digest="$("$py" server.py --manifest 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -1)"
[[ -n "$digest" && "$digest" == "$(tr -d ' \r\n' < .manifest-digest)" ]] && ok "manifest matches the pin" || bad "manifest differs from .manifest-digest"

echo "Launcher"
[[ -x scripts/run-server.sh ]] && ok "run-server.sh is executable" || bad "chmod +x scripts/run-server.sh"
if [[ -f .env ]]; then
  [[ -z "$(find .env -perm /077)" ]] && ok ".env is private" || bad ".env is readable by others: chmod 600 .env"
else
  warn "no .env: hash reputation needs VIRUSTOTAL_API_KEY"
fi
hello='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"wsl-check","version":"0"}}}'
reply="$(printf '%s\n' "$hello" | timeout 20 ./scripts/run-server.sh 2>/dev/null | head -1)"
[[ "$reply" == '{"jsonrpc":"2.0","id":1,"result"'* ]] && ok "server answers over stdio" || bad "no valid reply over stdio: ${reply:0:120}"

echo
if ((fails)); then echo "$fails check(s) failed."; exit 1; fi
echo "All checks passed."
