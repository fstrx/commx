@echo off
rem Installs commx for this user (direct connections). See install-windows.ps1 for options.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1" %*
pause
