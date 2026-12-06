#!/usr/bin/env bash
set -euo pipefail

# Install a Linux systemd user service running the locally built gemini-local-mcp
# (pinned lockfile build, zero npx -y usage).

DATA_DIR="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_CLI="$REPO_ROOT/dist/cli.js"

if [[ ! -f "$DIST_CLI" ]]; then
  echo "Error: $DIST_CLI not found. Run 'pnpm install && pnpm build' first." >&2
  exit 1
fi

NODE_BIN="$(command -v node)"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_FILE="$UNIT_DIR/gemini-local-mcp.service"
mkdir -p "$UNIT_DIR"

EXEC_START="$NODE_BIN \"$DIST_CLI\" start"
if [[ -n "$DATA_DIR" ]]; then
  EXEC_START="$EXEC_START --data-dir \"$DATA_DIR\""
fi

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=gemini-local-mcp (Secure Single-Process Gemini Custom MCP Server)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$REPO_ROOT
Environment="PATH=$PATH"
ExecStart=$EXEC_START
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now gemini-local-mcp.service
echo "Installed and started systemd user service: $UNIT_FILE"
echo "To expose permanently, also run: sudo tailscale funnel --bg 8020"
echo "Note: For maximum safety, prefer ./scripts/session.sh unless you truly need always-on access."
