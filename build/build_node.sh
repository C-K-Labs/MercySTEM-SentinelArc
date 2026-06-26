#!/usr/bin/env bash
# CyberReporting Node — macOS/Linux build script
# Mercy University STEM Ready SRI 2026
# Usage: bash build/build_node.sh (from project root or any directory)
# chmod +x build/build_node.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

echo "[1/3] Installing Python dependencies..."
pip3 install pyinstaller scapy flask flask-cors requests -q
if [ $? -ne 0 ]; then
    echo "ERROR: pip3 install failed. Check your Python environment."
    exit 1
fi

echo "[2/3] Running PyInstaller..."
pyinstaller build/node.spec --distpath dist --workpath build/work --noconfirm
if [ $? -ne 0 ]; then
    echo "ERROR: PyInstaller failed. Check the output above."
    exit 1
fi

echo "[3/3] Build complete."
echo "Done. File: dist/CyberReporting_Node"

OS="$(uname -s)"
if [ "$OS" = "Darwin" ]; then
    open dist/
else
    xdg-open dist/ 2>/dev/null || true
fi
