#!/bin/bash
# Backdit Linux Service Uninstaller
# Removes the systemd user service

set -e

SERVICE_NAME="backdit.service"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"

echo "🗑️  Uninstalling Backdit systemd user service..."

# Stop the service if running
systemctl --user stop backdit 2>/dev/null || true

# Disable the service
systemctl --user disable backdit 2>/dev/null || true

# Remove the service file
rm -f "$SYSTEMD_USER_DIR/$SERVICE_NAME"

# Reload systemd
systemctl --user daemon-reload

echo "✅ Backdit service uninstalled!"
