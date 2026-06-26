@echo off
rem SentinelArc — Start Launcher (requires administrator)
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
for /f "delims=" %%i in ('py -c "import sys,os;print(os.path.dirname(sys.executable))"') do set PYDIR=%%i
set PYWEXE=%PYDIR%\pythonw.exe
if exist "%PYWEXE%" (
    start "" "%PYWEXE%" "%~dp0host_launcher.py"
) else (
    start "" py "%~dp0host_launcher.py"
)