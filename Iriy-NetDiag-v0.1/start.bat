@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows.ps1" %*
set "rc=%errorlevel%"
echo Exit code: %rc%
pause
exit /b %rc%
