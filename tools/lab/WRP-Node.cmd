@echo off
cd /d "%~dp0..\.."
python -B -m wrp_runtime --profile "%LOCALAPPDATA%\WRP-Live\federation1"
if errorlevel 1 pause
