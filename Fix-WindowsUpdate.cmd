@echo off
:: Self-elevating launcher for Fix-WindowsUpdate.ps1
setlocal
set "SCRIPT=%~dp0Fix-WindowsUpdate.ps1"

net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0Fix-WindowsUpdate.ps1\" %*'"
  exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
exit /b %ERRORLEVEL%
