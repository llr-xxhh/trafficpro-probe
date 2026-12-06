@echo off
chcp 65002 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop.ps1"
echo TrafficPro-H加强 服务已停止。
pause
