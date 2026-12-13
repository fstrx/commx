@echo off
rem Installs commx for this user and runs it over Tor (downloads Tor from torproject.org).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1" -Tor %*
pause
