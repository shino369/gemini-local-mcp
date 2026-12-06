#!/usr/bin/env bash
set -euo pipefail

PLIST_FILE="$HOME/Library/LaunchAgents/com.gemini-local-mcp.server.plist"
launchctl bootout "gui/$(id -u)" "$PLIST_FILE" 2>/dev/null || true
if [[ -f "$PLIST_FILE" ]]; then
  rm -f "$PLIST_FILE"
  echo "Removed macOS LaunchAgent: $PLIST_FILE"
else
  echo "macOS LaunchAgent not found: $PLIST_FILE"
fi
