@echo off
REM ===========================================================================
REM  Build SentinelArc_Simulator.exe (single-file, no console).
REM  Requires: Python 3 with pywebview and pyinstaller installed.
REM      py -m pip install pywebview pyinstaller
REM  Run this file from inside the simulator\ folder by double-clicking it,
REM  or from a terminal:  build.bat
REM ===========================================================================
setlocal
cd /d "%~dp0"

echo [*] Building SentinelArc Cyber Range Simulator...
py -m PyInstaller --noconfirm --clean SentinelArc_Simulator.spec
if errorlevel 1 (
    echo [!] Build failed. Make sure pywebview and pyinstaller are installed:
    echo     py -m pip install pywebview pyinstaller
    pause
    exit /b 1
)

echo.
echo [+] Done. The executable is at:
echo     %~dp0dist\SentinelArc_Simulator.exe
echo.
pause
