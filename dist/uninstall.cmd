@echo off
rem Removes commx. Saved aliases are kept unless you delete them yourself.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1" -Uninstall
pause
