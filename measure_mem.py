# -*- coding: utf-8 -*-
"""测量 trafficpro-cli 分析一个 pcap 时的峰值内存（RSS 轮询采样）。"""
import subprocess
import sys
import time

import psutil

EXE = r"C:/Users/wo/Desktop/项目/TrafficPro-R/rust-engine/target/release/trafficpro-cli.exe"


def measure(target: str) -> float:
    p = subprocess.Popen(
        [EXE, target],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc = psutil.Process(p.pid)
    peak = 0
    while p.poll() is None:
        try:
            peak = max(peak, proc.memory_info().rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            break
        time.sleep(0.001)
    return peak / 1048576.0


if __name__ == "__main__":
    for target in sys.argv[1:]:
        mb = measure(target)
        print(f"peak_rss={mb:8.1f} MB  <- {target}")
