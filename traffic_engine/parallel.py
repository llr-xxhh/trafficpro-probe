# -*- coding: utf-8 -*-
"""大包并行解析：editcap 切段 → 多进程各自跑 tshark → 合并会话。

为什么用进程不用线程：
Python 侧要逐行解析 tshark 输出（csv + 字段映射），这段是纯 CPU 的 Python 代码，
线程受 GIL 串行化，实测 4 线程耗时 = 4 段串行之和，白忙。进程池才能真正并行。

为什么按包数切而不是按流：tshark 读不了"指定流"，按流切要先扫一遍拿流号、
再对原文件跑 N 次（IO 放大 N 倍）。按包数切只需 editcap 一遍。

代价：跨段边界的 TCP 流会被截断（请求在 A 段、响应在 B 段），
这些会话 completed=0，数量通常是每段 1 条量级。
"""
from __future__ import annotations

import math
import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .storage import get_storage
from .tshark import find_tshark
from .parallel_worker import run_part

ROOT = Path(__file__).resolve().parents[1]


def _editcap() -> str:
    cands = [
        Path(find_tshark()).parent / "editcap.exe",
        r"C:\Program Files\Wireshark\editcap.exe",
        "editcap",
    ]
    for c in cands:
        if os.path.exists(str(c)) or shutil.which(str(c)):
            return str(c)
    raise FileNotFoundError("未找到 editcap.exe")


def _packet_total(pcap: str) -> int:
    import re
    out = subprocess.run(
        [find_tshark(), "-r", pcap, "-q", "-z", "io,stat,0"],
        capture_output=True, timeout=900,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.decode("utf-8", "replace")
    nums = re.findall(r"\|\s*[\d.]+ <> [\d.]+\s*\|\s*(\d+)\s*\|", out)
    return int(nums[-1]) if nums else 0


def split_pcap(pcap: str, parts: int, workdir: str) -> list[str]:
    """按包数均分（editcap -c），返回分段文件列表（自然序）。"""
    total = _packet_total(pcap)
    if total < parts * 1000:
        return [pcap]
    per = math.ceil(total / parts)
    prefix = os.path.join(workdir, "part")
    subprocess.run(
        [_editcap(), "-c", str(per), pcap, prefix],
        check=True, capture_output=True, timeout=3600,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    files = sorted(str(p) for p in Path(workdir).glob("part_*"))
    return files or [pcap]


def analyze_parallel(pcap: str, main_store, task_id: str, parts: int = 4,
                     workers: int = 4, progress=None):
    """并行解析并合并到 main_store 的 task_id 下，返回 (会话数, 耗时, 帧数)。"""
    import json as _json

    t0 = time.time()
    dbg = bool(os.environ.get("TRAFFICPRO_PARALLEL_DEBUG"))
    workdir = tempfile.mkdtemp(prefix="tp_par_")
    try:
        segs = split_pcap(pcap, parts, workdir)
        if dbg:
            print(f"[par] 切分 {time.time()-t0:.2f}s -> {len(segs)} 段", flush=True)

        if len(segs) == 1:      # 太小不值得并行，退回顺序
            from .engine import analyze
            tid, sessions, elapsed = analyze(pcap, main_store, task_id=task_id,
                                             name=task_id, enable_split=False)
            return sessions, elapsed, _packet_total(pcap)

        payloads = [{"idx": i, "seg": seg, "db": os.path.join(workdir, f"part_{i}.db"),
                     "root": str(ROOT)} for i, seg in enumerate(segs)]
        with ProcessPoolExecutor(max_workers=min(workers, len(segs))) as ex:
            results = list(ex.map(run_part, payloads))
        if dbg:
            print(f"[par] 分段解析+扫描 {time.time()-t0:.2f}s", flush=True)

        merged, packets = 0, 0
        alert_keys = set()      # 分段扫描会在边界重复报同一五元组，合并时按全局去重
        for idx, sessions, pkt in sorted(results):
            packets += pkt
            st = get_storage("sqlite", db_path=os.path.join(workdir, f"part_{idx}.db"))
            tid = f"part_{idx}"
            batch = []
            for r in st.conn.execute("SELECT * FROM http_sessions WHERE task_id=?", (tid,)):
                d = dict(r)
                d["req_headers"] = _json.loads(d.get("req_headers") or "{}")
                d["resp_headers"] = _json.loads(d.get("resp_headers") or "{}")
                d["dangers"] = _json.loads(d.get("dangers") or "[]")
                d["req_body_binary"] = bool(d.get("req_body_binary"))
                d["resp_body_binary"] = bool(d.get("resp_body_binary"))
                d["completed"] = bool(d.get("completed"))
                # 流号在每段都从 0 开始，合并时必须错开，否则不同流撞成一个
                d["stream_id"] = str(idx * 100000 + int(d.get("stream_id") or 0))
                d["pair_id"] = f"{idx}:{d.get('pair_id') or ''}"
                batch.append(d)
                if len(batch) >= 500:
                    main_store.write_sessions(task_id, batch)
                    merged += len(batch)
                    batch.clear()
            if batch:
                main_store.write_sessions(task_id, batch)
                merged += len(batch)
            for a in st.conn.execute(
                    "SELECT src_ip,dst_ip,src_port,dst_port,protocol,rule_id,rule_name,"
                    "severity,payload_snippet,timestamp FROM alerts WHERE task_id=?", (tid,)):
                akey = (a["src_ip"], a["dst_ip"], a["src_port"], a["dst_port"],
                        a["rule_id"], a["rule_name"])
                if akey in alert_keys:
                    continue
                alert_keys.add(akey)
                main_store.conn.execute(
                    "INSERT INTO alerts (task_id,timestamp,src_ip,dst_ip,src_port,dst_port,"
                    "protocol,rule_id,rule_name,severity,payload_snippet) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (task_id, a["timestamp"], a["src_ip"], a["dst_ip"], a["src_port"],
                     a["dst_port"], a["protocol"], a["rule_id"], a["rule_name"],
                     a["severity"], a["payload_snippet"]))
            st.conn.close()
            main_store.commit()
            if progress:
                progress(merged)
        if dbg:
            print(f"[par] 合并+提交 {time.time()-t0:.2f}s", flush=True)
        return merged, time.time() - t0, packets or _packet_total(pcap)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
