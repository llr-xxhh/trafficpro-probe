# -*- coding: utf-8 -*-
"""TrafficPro 端到端自测：analyze -> tasks -> show -> export"""
import subprocess
import sys
import os

ROOT = r"C:\Users\wo\Desktop\项目\TrafficPro"
PY = r"C:\Users\wo\Desktop\项目\TrafficWeb\.venv\Scripts\python.exe"
PCAP = r"C:\Users\wo\Desktop\项目\TrafficWeb\webapp\backend\data\uploads\test_traffic.pcap"

env = dict(os.environ, PYTHONIOENCODING="utf-8")

def run(args):
    r = subprocess.run([PY, "cli.py"] + args, cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env, timeout=300)
    out = (r.stdout or "") + (("\n[stderr] " + r.stderr) if r.stderr.strip() else "")
    return r.returncode, out.strip()

print("=== 1. analyze ===")
code, out = run(["analyze", PCAP])
print(out or f"(exit {code})")

print("\n=== 2. tasks ===")
code, out = run(["tasks"])
print(out or f"(exit {code})")

print("\n=== 3. show ===")
# 取最新 task_id（从 analyze 输出里抓）
import re
m = re.search(r"task_id=(task_\d+)", out)
# 重新跑一次 tasks 解析
code, tout = run(["tasks"])
m = re.search(r"(task_\d+)", tout)
if m:
    code, out = run(["show", m.group(1), "--limit", "10"])
    print(out or f"(exit {code})")

    print("\n=== 4. export ===")
    code, out = run(["export", m.group(1), "-o", os.path.join(ROOT, "data", "smoke_export.txt")])
    print(out or f"(exit {code})")
