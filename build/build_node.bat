@echo off
REM CyberReporting Node — Windows build script
REM Mercy University STEM Ready SRI 2026
REM Run from any directory: double-click or call from CMD

cd /d "%~dp0.."

echo [1/3] Installing Python dependencies...
pip install pyinstaller scapy flask flask-cors requests -q
if %errorlevel% neq 0 (
    echo ERROR: pip install failed. Check your Python environment.
    pause
    exit /b 1
)

echo [2/3] Running PyInstaller...
pyinstaller build\node.spec --distpath dist --workpath build\work --noconfirm
if %errorlevel% neq 0 (
    echo ERROR: PyInstaller failed. Check the output above.
    pause
    exit /b 1
)

echo [3/3] Build complete.
echo Done. File: dist\CyberReporting_Node.exe
pause
