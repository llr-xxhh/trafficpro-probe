@echo off
chcp 65001 >nul
where pwsh >nul 2>nul
if %errorlevel%==0 (
  pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop.ps1"
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop.ps1"
)
echo TrafficPro-H探针版 便携版已停止。