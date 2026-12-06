# -*- coding: utf-8 -*-
"""输入源适配：目前支持 pcap 文件；实时抓包（tshark -i / SSH 远程）为预留扩展点。"""
import subprocess


def open_pcap_stream(cmd: list):
    """启动 tshark 子进程，返回 (proc, stdout_iter)。"""
    # CREATE_NO_WINDOW: pythonw 无窗口运行时阻止 tshark 控制台子进程弹出黑窗
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return proc, proc.stdout
