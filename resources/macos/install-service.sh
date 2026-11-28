#!/bin/bash
# Backdit macOS Service Installer
# Installs the LaunchAgent for auto-start on login

set -e

PLIST_NAME="io.backdit.daemon.plist"
AGENTS_DIR="$HOME/Library/LaunchAgents"
APP_DIR="/Applications/Backdit.app/Contents/Resources"

echo "📦 Installing Backdit LaunchAgent..."

# Create LaunchAgents dir if it doesn't exist
mkdir -p "$AGENTS_DIR"

# Copy the plist
if [ -f "$APP_DIR/$PLIST_NAME" ]; then
    cp "$APP_DIR/$PLIST_NAME" "$AGENTS_DIR/"
else
    echo "❌ Error: $PLIST_NAME not found in $APP_DIR"
    exit 1
fi

# Load the agent
launchctl load "$AGENTS_DIR/$PLIST_NAME"

echo "✅ Backdit service installed!"
echo "   The daemon will now start automatically on login."
echo ""
echo "   To check status: launchctl list | grep backdit"
echo "   To stop:         launchctl unload ~/Library/LaunchAgents/$PLIST_NAME"
