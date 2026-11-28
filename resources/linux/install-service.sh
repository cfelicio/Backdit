#!/bin/bash
# Backdit Linux Service Installer
# Installs the systemd user service for auto-start on login

set -e

SERVICE_NAME="backdit.service"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
SCRIPT_DIR="$(dirname "$0")"

echo "📦 Installing Backdit systemd user service..."

# Create systemd user directory if it doesn't exist
mkdir -p "$SYSTEMD_USER_DIR"

# Copy the service file
if [ -f "$SCRIPT_DIR/$SERVICE_NAME" ]; then
    cp "$SCRIPT_DIR/$SERVICE_NAME" "$SYSTEMD_USER_DIR/"
else
    echo "❌ Error: $SERVICE_NAME not found"
    exit 1
fi

# Reload systemd user daemon
systemctl --user daemon-reload

# Enable the service (auto-start on login)
systemctl --user enable backdit

# Start the service now
systemctl --user start backdit

echo "✅ Backdit service installed and started!"
echo ""
echo "   Status:  systemctl --user status backdit"
echo "   Logs:    journalctl --user -u backdit -f"
echo "   Stop:    systemctl --user stop backdit"
echo "   Disable: systemctl --user disable backdit"
