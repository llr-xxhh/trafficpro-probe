# -*- coding: utf-8 -*-
"""实时抓包 sidecar 管理：按需拉起 Go 采集端（tshark-live.exe），随主进程退出。

内存安全设计（Go 侧已实现）：
- 原始包由 tshark -w 环形落盘（-b filesize/files 封顶自动滚动），进程内存不攒包；
- SSE 慢客户端直接丢帧，不阻塞采集；
- 包详情按时间戳回读磁盘现解析（-c 1），快照流式合并分片。
"""
import atexit
import json
import os
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "realtime" / "tshark-live.exe"
RING = ROOT / "data" / "live"

_lock = threading.Lock()
_proc = None
_base = None


def _free_port() -> int:
    for p in range(7830, 7850):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("7830-7849 端口均被占用")


def _get(path: str, timeout=30):
    with urllib.request.urlopen(_base + path, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _pick_tshark() -> str:
    """live 抓包需要 dumpcap：便携 lib 若缺 dumpcap，退回系统完整 Wireshark。"""
    lib = ROOT / "lib" / "tshark.exe"
    if lib.is_file() and (ROOT / "lib" / "dumpcap.exe").is_file():
        return str(lib)
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        d = os.environ.get(env, "")
        if d:
            p = Path(d) / "Wireshark"
            if (p / "tshark.exe").is_file() and (p / "dumpcap.exe").is_file():
                return str(p / "tshark.exe")
    from traffic_engine.tshark import find_tshark
    return find_tshark()


def ensure() -> str:
    """返回 sidecar base url；未运行则拉起并等健康。"""
    global _proc, _base
    with _lock:
        if _proc is not None and _proc.poll() is None:
            return _base
        if not EXE.is_file():
            raise RuntimeError(f"缺少采集端: {EXE}")
        ts = _pick_tshark()
        if not ts:
            raise RuntimeError("未找到 tshark（lib/ 或系统安装）")
        port = _free_port()
        RING.mkdir(parents=True, exist_ok=True)
        _base = f"http://127.0.0.1:{port}"
        _proc = subprocess.Popen(
            [str(EXE), "-addr", f"127.0.0.1:{port}", "-open=false", "-local",
             "-tshark", str(ts), "-ringdir", str(RING)],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            cwd=str(ROOT),
        )
        for _ in range(30):
            try:
                _get("/api/config", timeout=1)
                return _base
            except Exception:
                time.sleep(0.1)
        stop()
        raise RuntimeError("采集端启动超时")


def snapshot(since: float = 0) -> str:
    """让 Go 合并环形分片，返回可交给解析流水线的 pcap 路径。
    since>0 时只合并该时间戳之后的新增分片（微批检测增量窗口）。"""
    ensure()
    path = "/api/snapshot" + (f"?since={since:.6f}" if since > 0 else "")
    d = _get(path, timeout=120)
    if d.get("error"):
        raise RuntimeError(d["error"])
    return d["path"]


def stop():
    global _proc
    with _lock:
        if _proc is not None:
            try:
                _proc.terminate()
                _proc.wait(timeout=3)
            except Exception:
                try:
                    _proc.kill()
                except Exception:
                    pass
            _proc = None


atexit.register(stop)
