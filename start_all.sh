#!/usr/bin/env bash
# Mercy University STEM Ready SRI 2026 — CyberReporting startup script
# Make executable: chmod +x start_all.sh
# Usage: sudo bash start_all.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Check for root/sudo (warn only, do not exit)
if [ "$(id -u)" -ne 0 ]; then
    echo "WARNING: Not running as root. The detection server requires root for packet capture."
fi

# Detect OS
OS="$(uname -s)"

open_terminal() {
    local title="$1"
    local cmd="$2"
    if [ "$OS" = "Darwin" ]; then
        osascript -e "tell application \"Terminal\" to do script \"$cmd\""
    elif command -v gnome-terminal &>/dev/null; then
        gnome-terminal --title="$title" -- bash -c "$cmd; exec bash" &
    elif command -v xterm &>/dev/null; then
        xterm -title "$title" -e bash -c "$cmd; exec bash" &
    else
        bash -c "$cmd" &
    fi
}

echo "[1/4] Starting IncidentReporter..."
open_terminal "IncidentReporter" "cd \"$SCRIPT_DIR/IncidentReporter\" && dotnet run"

echo "[2/4] Waiting 3 seconds..."
sleep 3

echo "[3/4] Starting Detection Server..."
open_terminal "CyberReporting - Detection Server" "cd \"$SCRIPT_DIR/detection\" && sudo python3 detection_server.py"

echo "[4/4] Waiting 2 seconds..."
sleep 2

echo "Opening dashboard..."
if [ "$OS" = "Darwin" ]; then
    open "$SCRIPT_DIR/detection/netwatch.html"
else
    xdg-open "$SCRIPT_DIR/detection/netwatch.html"
fi

echo "All systems started."
