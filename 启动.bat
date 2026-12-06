@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动 TrafficPro-H探针版 便携版 ...
start "" "runtime\python\pythonw.exe" "app\launcher.py"