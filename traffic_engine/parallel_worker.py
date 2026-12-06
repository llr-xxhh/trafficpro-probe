# -*- coding: utf-8 -*-
"""并行解析的进程池 worker（必须是模块级函数，Windows spawn 才能 pickle）。"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path


def _packets(pcap: str) -> int:
    from .tshark import find_tshark
    out = subprocess.run(
        [find_tshark(), "-r", pcap, "-q", "-z", "io,stat,0"],
        capture_output=True, timeout=900,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.decode("utf-8", "replace")
    nums = re.findall(r"\|\s*[\d.]+ <> [\d.]+\s*\|\s*(\d+)\s*\|", out)
    return int(nums[-1]) if nums else 0


def run_part(payload: dict):
    """解析一个分段：analyze → 扫规则 → 返回 (idx, 会话数, 帧数, 临时库路径)。"""
    idx = payload["idx"]
    seg = payload["seg"]
    db = payload["db"]
    root = payload["root"]

    from .engine import analyze
    from .storage import get_storage
    import trafficpro

    st = get_storage("sqlite", db_path=db)
    tid, sessions, _el = analyze(seg, st, task_id=f"part_{idx}", name=f"part_{idx}",
                                 enable_split=False)
    try:
        trafficpro.scan_sqlite(
            db, tid,
            baseline_rules_path=str(Path(root) / "config_baseline.yaml"),
            rules_lib_dir=str(Path(root) / "lib"),
            rules_db_path=db)
    except Exception as e:
        print(f"[parallel] 分段扫描失败 {e}", flush=True)
    pkt = _packets(seg)
    st.conn.close()
    return idx, sessions, pkt
