# -*- coding: utf-8 -*-
"""TrafficPro 测试总入口。

用法（在项目根目录）：
    <venv>/python.exe tests/run_all.py            # 离线 + 在线（服务未启动则跳过在线层）
    <venv>/python.exe tests/run_all.py --offline  # 仅离线检查

分层：
- 离线层：规则库 / 请求体扫描 / 过滤器语法 / 前端 JS 静态检查（不依赖服务）
- 在线层：全 API 冒烟 / 一键重扫（需 webapp/app.py 运行在 127.0.0.1:5002）
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from _common import Checker, service_up  # noqa: E402

OFFLINE = [
    ("规则库", [sys.executable, str(HERE / "check_rules.py")]),
    ("过滤器语法", [sys.executable, str(HERE / "check_filters.py")]),
    ("检测框架治理", [sys.executable, str(HERE / "test_findings_governance.py")]),
    ("前端静态", ["node", str(HERE / "check_js.js")]),
]
ONLINE = [
    ("全 API 冒烟", [sys.executable, str(HERE / "api_smoke.py")]),
    ("一键重扫", [sys.executable, str(HERE / "api_rescan.py")]),
]


def run_one(name, cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    out = (r.stdout or "")
    print(f"\n----- {name} -----")
    print(out.rstrip() or "(无输出)")
    if r.returncode != 0 and r.stderr:
        tail = "\n".join(r.stderr.strip().splitlines()[-4:])
        print("[stderr] " + tail)
    return r.returncode == 0


def main():
    offline_only = "--offline" in sys.argv
    results = []

    print("=" * 56)
    print("  TrafficPro 测试套件 —— 离线层")
    print("=" * 56)
    for name, cmd in OFFLINE:
        results.append((name, run_one(name, cmd)))

    if not offline_only:
        print()
        print("=" * 56)
        print("  TrafficPro 测试套件 —— 在线层（需服务在 5002）")
        print("=" * 56)
        if service_up(wait_seconds=3):
            for name, cmd in ONLINE:
                results.append((name, run_one(name, cmd)))
        else:
            print("  ⚠ 服务未启动，跳过在线层（启动 webapp/app.py 后重跑，或加 --offline）")

    print()
    print("=" * 56)
    print("  汇总")
    print("=" * 56)
    for name, passed in results:
        print(("  ✓ " if passed else "  ✗ ") + name)
    failed = [n for n, p in results if not p]
    print(f"\n通过 {len(results) - len(failed)} / {len(results)} 组" + (f"，失败: {failed}" if failed else "，全部通过"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
