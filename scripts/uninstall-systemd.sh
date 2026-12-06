#!/usr/bin/env bash
set -euo pipefail

UNIT_FILE="$HOME/.config/systemd/user/gemini-local-mcp.service"
systemctl --user disable --now gemini-local-mcp.service 2>/dev/null || true
if [[ -f "$UNIT_FILE" ]]; then
  rm -f "$UNIT_FILE"
  systemctl --user daemon-reload
  echo "Removed systemd user service: $UNIT_FILE"
else
  echo "systemd user service not found: $UNIT_FILE"
fi
