@echo off
REM WIR - one-click start: capture, dashboard and browser
cd /d "%~dp0"
start "WIR capture" cmd /k python capture.py
start "WIR dashboard" cmd /k python app.py
timeout /t 4 /nobreak >nul
start "" https://localhost:5000
