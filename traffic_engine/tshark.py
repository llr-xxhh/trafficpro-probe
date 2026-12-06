# -*- coding: utf-8 -*-
"""tshark 定位与命令构建。字段布局是协议插件的契约，改动需同步 protocols/。"""
import os
import shutil
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# 协议插件声明的字段集合（目前由 http 插件使用）
TSHARK_FIELDS = [
    "tcp.stream",             # 0
    "http.request.method",    # 1
    "http.request.uri",       # 2
    "http.request.version",   # 3
    "http.request.line",      # 4
    "http.response.version",  # 5
    "http.response.code",     # 6
    "http.response.phrase",   # 7
    "http.response.line",     # 8
    "http.file_data",         # 9
    "ip.src",                 # 10
    "http.request.full_uri",  # 11
    "http.x_forwarded_for",   # 12
    "frame.time",             # 13
    "http.request_in",        # 14
    "http.response_in",       # 15
    "frame.number",           # 16
    "http2.streamid",         # 17
    "http2.header.name",      # 18
    "http2.header.value",     # 19
    "http2.data.data",        # 20
    "ip.dst",                 # 21
    "frame.time_epoch",       # 22
]

TSHARK_CANDIDATES = [
    str(PROJECT_ROOT / "lib" / "tshark.exe"),
    r"C:\Program Files\Wireshark\tshark.exe",
    "tshark",
]


def find_tshark() -> str:
    for cand in TSHARK_CANDIDATES:
        if os.path.exists(cand) or shutil.which(cand):
            return cand
    raise FileNotFoundError("未找到 tshark：请确认 lib/tshark.exe 存在或安装 Wireshark")


def build_command(pcap_path: str, tshark_path: str, fields: list,
                  display_filter: str, sslkeylogfile: str = None) -> list:
    cmd = [tshark_path, "-r", pcap_path, "-T", "fields", "-Y", display_filter]
    for f in fields:
        cmd.extend(["-e", f])
    cmd.extend(["-E", "separator=|", "-E", "quote=d"])
    if not sslkeylogfile:
        # 没给密钥日志时，443 上的 TLS 本来也解不开；按 h2 试解一次，
        # 明文 h2（prior knowledge）能直接读出伪头部。给了 keylog 就不这么做，
        # 否则会覆盖 SSL 解密流程。
        cmd.extend(["-d", "tcp.port==443,http2"])
    if sslkeylogfile:
        cmd.extend(["-o", f"ssl.keylog_file:{sslkeylogfile}"])
    return cmd
