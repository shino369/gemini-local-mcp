#!/usr/bin/env bash
set -euo pipefail

# Start gemini-local-mcp and open Tailscale Funnel on demand (macOS / Linux).
# Automatically turns Tailscale Funnel OFF on Ctrl+C or exit.

DATA_DIR=""
PORT=""
NO_FUNNEL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --data-dir)
      DATA_DIR="${2:?--data-dir requires a path}"
      shift 2
      ;;
    --data-dir=*)
      DATA_DIR="${1#*=}"
      shift
      ;;
    --port)
      PORT="${2:?--port requires a number}"
      shift 2
      ;;
    --port=*)
      PORT="${1#*=}"
      shift
      ;;
    --no-funnel)
      NO_FUNNEL=1
      shift
      ;;
    -h|--help)
      echo "Usage: ./scripts/session.sh [--data-dir <dir>] [--port <port>] [--no-funnel]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_CLI="$REPO_ROOT/dist/cli.js"

if [[ ! -f "$DIST_CLI" ]]; then
  echo "Building gemini-local-mcp..."
  (cd "$REPO_ROOT" && pnpm build)
fi

EFFECTIVE_DATA_DIR="${DATA_DIR:-${GEMINI_MCP_DATA_DIR:-$HOME/.gemini-local-mcp}}"
SETTINGS_FILE="$EFFECTIVE_DATA_DIR/settings.json"

if [[ -z "$PORT" ]]; then
  if [[ -f "$SETTINGS_FILE" ]]; then
    PORT="$(node -e 'const fs=require("node:fs"); const s=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); if (s.listenPort) console.log(s.listenPort);' "$SETTINGS_FILE" 2>/dev/null || true)"
  fi
  PORT="${PORT:-8020}"
fi

resolve_tailscale() {
  if command -v tailscale >/dev/null 2>&1; then
    command -v tailscale
    return 0
  fi
  if [[ -x "/Applications/Tailscale.app/Contents/MacOS/Tailscale" ]]; then
    echo "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    return 0
  fi
  return 1
}

TAILSCALE_BIN=""
FUNNEL_STARTED=0

cleanup() {
  if [[ "$FUNNEL_STARTED" -eq 1 && -n "$TAILSCALE_BIN" ]]; then
    echo ""
    echo "[session] Closing Tailscale Funnel (https=443 off)..."
    if "$TAILSCALE_BIN" funnel --https=443 off >/dev/null 2>&1; then
      echo "[session] Tailscale Funnel closed cleanly."
    else
      echo "[session] Warning: failed to close Tailscale Funnel. Run: $TAILSCALE_BIN funnel --https=443 off" >&2
    fi
  fi
}
trap cleanup EXIT INT TERM

if [[ "$NO_FUNNEL" -eq 0 ]]; then
  TAILSCALE_BIN="$(resolve_tailscale)" || {
    echo "Error: tailscale CLI not found in PATH or /Applications/Tailscale.app." >&2
    exit 1
  }
  echo "[session] Enabling Tailscale Funnel -> http://127.0.0.1:${PORT} ..."
  "$TAILSCALE_BIN" funnel --bg "$PORT"
  FUNNEL_STARTED=1
  echo "[session] Tailscale Funnel active. Press Ctrl+C to stop server and close Funnel."
fi

CLI_ARGS=("$DIST_CLI" "start")
if [[ -n "$DATA_DIR" ]]; then
  CLI_ARGS+=("--data-dir" "$DATA_DIR")
fi

node "${CLI_ARGS[@]}"
