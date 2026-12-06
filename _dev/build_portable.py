# -*- coding: utf-8 -*-
"""构建 TrafficPro-H加强 便携版：内嵌 Python 运行时 + 依赖 + tshark/dumpcap + Go 采集端，解压即用。

用法：
    .venv\\Scripts\\python.exe _dev/build_portable.py [输出目录]

产出结构：
    TrafficPro-H加强-便携版/
      启动.vbs / 启动.bat / 停止.bat
      app/                代码、配置、lib(tshark+dumpcap)、realtime(Go采集端)、data(规则/词表/情报)
      runtime/python/     嵌入式 Python 3.11 + site-packages

相对路径约定：lib/tshark.exe 自动调用同目录 dumpcap.exe；webapp/realtime.py 以
项目根为基准定位 lib 与 realtime，整包拷到任何目录/机器都能跑（live 抓包仍需目标机装 Npcap）。
"""
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "_dev" / "cache" / "py311-embed.zip"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "TrafficPro-H加强-便携版"

APP_DIRS = ["webapp", "traffic_engine", "lib", "realtime"]
APP_FILES = ["config_baseline.yaml", "detectors.yaml", "TrafficPro.ico", "README.md", "requirements.txt", "launcher.py"]
IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", "*.db", "*.db-wal", "*.db-shm",
                                "uploads", "extracted", "live", "runtime", "*.pcap", "*.pcapng")


def build_runtime(dest: Path):
    if not CACHE.exists():
        raise SystemExit(f"缺少嵌入式包：{CACHE}（先下载 python-3.11.9-embed-amd64.zip）")
    with zipfile.ZipFile(CACHE) as z:
        z.extractall(dest)

    site = dest / "Lib" / "site-packages"
    site.mkdir(parents=True, exist_ok=True)
    src = ROOT / ".venv" / "Lib" / "site-packages"
    # 运行时用不到的构建/包管理工具，删掉省 ~12MB
    skip = {"__pycache__", "pip", "setuptools", "pkg_resources", "wheel",
            "_distutils_hack", "distutils-precedence.pth"}
    for item in src.iterdir():
        if item.name in skip or item.name.startswith("~"):
            continue
        target = site / item.name
        if item.is_dir():
            # 注意：这里不能用全局 IGNORE —— 它把名为 runtime 的目录也排除了，
            # 而 pythonnet/runtime 里正是 Python.Runtime.dll（GUI 依赖）
            shutil.copytree(item, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(item, target)

    # 嵌入式运行时默认不带 site，也不认 PYTHONPATH；用 ._pth 显式声明搜索路径
    (dest / "python311._pth").write_text(
        "python311.zip\n.\nLib\\site-packages\n..\\..\\app\nimport site\n", encoding="utf-8")


def build_app(dest: Path):
    for d in APP_DIRS:
        shutil.copytree(ROOT / d, dest / d, ignore=IGNORE, dirs_exist_ok=True)
    for f in APP_FILES:
        src = ROOT / f
        if src.exists():
            shutil.copy2(src, dest / f)

    # 便携包必须带 dumpcap（live 抓包依赖），缺了直接报错而不是静默出残包
    if not (dest / "lib" / "dumpcap.exe").is_file():
        raise SystemExit("lib/dumpcap.exe 缺失：live 抓包会不可用，先补齐再构建")

    data = dest / "data"
    for sub in ("rules", "lists", "intel"):
        src = ROOT / "data" / sub
        if src.exists():
            shutil.copytree(src, data / sub, ignore=IGNORE, dirs_exist_ok=True)
    (data / "uploads").mkdir(parents=True, exist_ok=True)
    (data / "extracted").mkdir(parents=True, exist_ok=True)


VBS = '''Set sh = CreateObject("WScript.Shell")
sh.CurrentDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.Run """runtime\\python\\pythonw.exe"" ""app\\launcher.py""", 0, False
'''

BAT = '''@echo off
chcp 936 >nul
cd /d "%~dp0"
echo 启动 TrafficPro-H加强 ...
start "" "runtime\\python\\pythonw.exe" "app\\launcher.py"
'''

STOP = '''@echo off
chcp 65002 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop.ps1"
echo TrafficPro-H加强 便携版已停止。
'''

STOP_PS1 = '''# 只停本目录下的进程（python/pythonw/tshark-live），不误杀其他版本
$root = $PSScriptRoot
Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -and
    $_.ExecutablePath.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -and
    $_.Name -match 'python|tshark-live'
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
'''


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    print("[1/3] 运行时 ...")
    build_runtime(OUT / "runtime" / "python")
    print("[2/3] 应用与数据 ...")
    build_app(OUT / "app")
    print("[3/3] 启动器 ...")
    (OUT / "启动.vbs").write_text(VBS, encoding="gbk")
    (OUT / "启动.bat").write_text(BAT, encoding="gbk")
    (OUT / "停止.bat").write_text(STOP, encoding="utf-8")
    (OUT / "stop.ps1").write_text(STOP_PS1, encoding="utf-8-sig")

    total = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file())
    print(f"完成：{OUT}  ({total/1048576:.0f} MB)")


if __name__ == "__main__":
    main()
