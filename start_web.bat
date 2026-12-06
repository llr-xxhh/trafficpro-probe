@echo off
cd /d "%~dp0"

:: Python detection: project .venv (pythonw, windowless) -> system fallback
set "PYW=%~dp0.venv\Scripts\pythonw.exe"
if not exist "%PYW%" set "PYW=pythonw"

:: launcher 自动选空闲端口(5002-5040)+单实例，避免与原版 TrafficPro-H 抢 5002
start "" "%PYW%" launcher.py
exit /b
