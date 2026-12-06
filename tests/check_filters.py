# -*- coding: utf-8 -*-
"""离线检查：中文条件构造器翻译出的 Wireshark 过滤器语法（真实 tshark 校验）。"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import Checker, sample_pcap  # noqa: E402
from traffic_engine.tshark import find_tshark  # noqa: E402

EXPRS = [
    ("源IP 是", "(ip.src==192.168.1.1)"),
    ("IP 是（源或目的）", "(ip.src==192.168.1.1 or ip.dst==192.168.1.1)"),
    ("IPv6 路由", "(ipv6.src==fe80::1)"),
    ("端口 是", "(tcp.port==80 or udp.port==80)"),
    ("源端口 大于", "(tcp.srcport>1024 or udp.srcport>1024)"),
    ("包长度 大于等于", "frame.len>=200"),
    ("协议 是", "(tcp or udp)"),
    ("协议 不是", "not (arp)"),
    ("Info 包含", '_ws.col.info contains "HTTP"'),
    ("Info 不包含", 'not (_ws.col.info contains "HTTP")'),
    ("Info 匹配正则", '_ws.col.info matches "GET|POST"'),
    ("多条件 且", "((ip.src==192.168.1.1) and (tcp.port==80 or udp.port==80))"),
    ("多条件 或", "((_ws.col.info contains \"HTTP\") or (tcp.srcport>1024 or udp.srcport>1024))"),
]


def main():
    c = Checker("过滤器语法")
    pcap = sample_pcap()
    exe = find_tshark()
    for label, expr in EXPRS:
        p = subprocess.run([exe, "-r", pcap, "-Y", expr, "-T", "fields", "-e", "frame.number"],
                           capture_output=True, timeout=120)
        c.ok(label, p.returncode == 0,
             p.stderr.decode("utf-8", "replace").strip()[:60] if p.returncode else "")
    return c.done()


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
