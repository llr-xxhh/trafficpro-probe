@echo off
chcp 65002 >nul
cd /d "%~dp0"

:: 一键环境初始化：在项目内建 .venv 并安装依赖（拷贝到新电脑后先跑一次这个）
:: 前提：目标机已安装 Python 3.8+（命令行能执行 python）

if exist ".venv\Scripts\python.exe" (
  echo [OK] .venv 已存在，无需重复初始化。
  pause
  exit /b 0
)

where python >nul 2>nul
if errorlevel 1 (
  echo [错误] 未找到 python。请先安装 Python 3.8+ 并勾选 "Add to PATH"，然后重跑本脚本。
  echo        下载地址: https://www.python.org/downloads/
  pause
  exit /b 1
)

echo [1/2] 创建项目内虚拟环境 .venv ...
python -m venv .venv
if errorlevel 1 (
  echo [错误] venv 创建失败。
  pause
  exit /b 1
)

echo [2/2] 安装依赖（flask / pyyaml / python-dateutil，需联网一次）...
".venv\Scripts\python.exe" -m pip install --upgrade pip -q
".venv\Scripts\python.exe" -m pip install -r requirements.txt -q
if errorlevel 1 (
  echo [错误] 依赖安装失败，请检查网络后重跑本脚本。
  pause
  exit /b 1
)

echo.
echo [完成] 环境就绪！双击 start_web.bat 启动平台。
pause
exit /b 0
