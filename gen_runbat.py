# -*- coding: utf-8 -*-
"""生成 run.bat（GBK 编码 + CRLF，cmd 专用，避免 UTF-8 乱码坑）"""
import os

BAT = r'''@echo off
title 流量分析专项平台
cd /d "%~dp0"
setlocal enabledelayedexpansion

rem ---- 优先用 TrafficWeb 的 venv Python（自带依赖），否则退回系统 python ----
set "PY=C:\Users\wo\Desktop\项目\TrafficWeb\.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"

:menu
cls
echo ================================================
echo             流量分析专项平台  TrafficPro
echo ================================================
echo    1. 解析 pcap 文件（可拖拽进来）
echo    2. 任务列表
echo    3. 查看会话明细（直接回车 = 最新任务）
echo    4. 导出会话明文 txt
echo    5. 打开数据目录
echo    0. 退出
echo ================================================
set "choice="
set /p "choice=请选择: "
if "%choice%"=="1" goto analyze
if "%choice%"=="2" goto tasks
if "%choice%"=="3" goto show
if "%choice%"=="4" goto export
if "%choice%"=="5" goto opendir
if "%choice%"=="0" exit /b
goto menu

:analyze
echo.
set "pcap="
set /p "pcap=输入或拖入 pcap 文件路径: "
set "pcap=%pcap:"=%"
if "%pcap%"=="" goto analyze
"%PY%" cli.py analyze "%pcap%"
echo.
pause
goto menu

:tasks
echo.
"%PY%" cli.py tasks
echo.
pause
goto menu

:show
echo.
set "tid="
set /p "tid=输入 task_id（直接回车 = 最新任务）: "
set "tid=%tid:"=%"
if "%tid%"=="" set "tid=latest"
"%PY%" cli.py show %tid% --limit 30
echo.
pause
goto menu

:export
echo.
set "tid="
set /p "tid=输入 task_id（直接回车 = 最新任务）: "
set "tid=%tid:"=%"
if "%tid%"=="" set "tid=latest"
"%PY%" cli.py export %tid% -o data\latest_export.txt
echo 已保存到 data\latest_export.txt
echo.
pause
goto menu

:opendir
start "" explorer "%~dp0data"
goto menu
'''

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run.bat")
with open(path, "w", encoding="gbk", newline="\r\n") as f:
    f.write(BAT)

# 校验：无 BOM、GBK 可解码
data = open(path, "rb").read()
assert not data.startswith(b"\xef\xbb\xbf"), "BOM 出现了！"
data.decode("gbk")
print(f"OK: {path}  ({len(data)} bytes, GBK + CRLF)")
