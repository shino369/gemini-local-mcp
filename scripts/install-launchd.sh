#!/usr/bin/env bash
set -euo pipefail

# Install a macOS launchd user agent running the locally built gemini-local-mcp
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
PLIST_DIR="$HOME/Library/LaunchAgents"
LOG_DIR="$HOME/Library/Logs"
PLIST_FILE="$PLIST_DIR/com.gemini-local-mcp.server.plist"
mkdir -p "$PLIST_DIR" "$LOG_DIR"

EXTRA_ARGS=""
if [[ -n "$DATA_DIR" ]]; then
  EXTRA_ARGS="    <string>--data-dir</string>
    <string>$DATA_DIR</string>"
fi

cat > "$PLIST_FILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.gemini-local-mcp.server</string>
  <key>ProgramArguments</key>
  <array>
    <string>$NODE_BIN</string>
    <string>$DIST_CLI</string>
    <string>start</string>
$EXTRA_ARGS
  </array>
  <key>WorkingDirectory</key>
  <string>$REPO_ROOT</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>$PATH</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$LOG_DIR/gemini-local-mcp.log</string>
  <key>StandardErrorPath</key>
  <string>$LOG_DIR/gemini-local-mcp.err.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)" "$PLIST_FILE" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST_FILE"
echo "Installed and started macOS LaunchAgent: $PLIST_FILE"
echo "Logs: $LOG_DIR/gemini-local-mcp.log"
echo "To expose permanently, also run: tailscale funnel --bg 8020"
echo "Note: For maximum safety, prefer ./scripts/session.sh unless you truly need always-on access."
