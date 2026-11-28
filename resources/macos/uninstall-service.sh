#!/bin/bash
# Backdit macOS Service Uninstaller
# Removes the LaunchAgent

set -e

PLIST_NAME="io.backdit.daemon.plist"
AGENTS_DIR="$HOME/Library/LaunchAgents"

echo "🗑️  Uninstalling Backdit LaunchAgent..."

# Unload if loaded
if launchctl list | grep -q "io.backdit.daemon"; then
    launchctl unload "$AGENTS_DIR/$PLIST_NAME" 2>/dev/null || true
fi

# Remove plist file
rm -f "$AGENTS_DIR/$PLIST_NAME"

echo "✅ Backdit service uninstalled!"
