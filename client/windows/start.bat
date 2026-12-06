@echo off
setlocal
powershell.exe -NoProfile -File "%~dp0windows.ps1" %*
set "rc=%errorlevel%"
echo Exit code: %rc%
exit /b %rc%
