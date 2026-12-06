# -*- coding: utf-8 -*-
"""测试公共设施：路径、HTTP 助手、服务探测、结果统计。"""
import glob
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:5002"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(path, timeout=120):
    with _OPENER.open(BASE + path, timeout=timeout) as r:
        return json.loads(r.read())


def post_json(path, body=None, timeout=120):
    req = urllib.request.Request(BASE + path, data=json.dumps(body or {}).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with _OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read())


def put_json(path, body=None, timeout=120):
    req = urllib.request.Request(BASE + path, data=json.dumps(body or {}).encode(), method="PUT",
                                 headers={"Content-Type": "application/json"})
    with _OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read())


def delete(path, timeout=120):
    req = urllib.request.Request(BASE + path, method="DELETE")
    with _OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read())


def service_up(wait_seconds=0):
    """探测 Web 服务；wait_seconds>0 时轮询等待。"""
    for _ in range(max(1, wait_seconds)):
        try:
            get("/api/tasks", timeout=5)
            return True
        except Exception:
            time.sleep(1)
    return False


def sample_pcap():
    """测试用 pcap：优先项目内 uploads，回退原项目样本。"""
    for pat in (str(ROOT / "data" / "uploads" / "*.pcap*"),
                r"C:/Users/wo/Desktop/项目/TrafficWeb/webapp/backend/data/uploads/*.pcap*"):
        hits = sorted(glob.glob(pat))
        if hits:
            return hits[0]
    raise FileNotFoundError("找不到测试用 pcap（data/uploads 与原项目样本均缺失）")


class Checker:
    """极简断言收集器：打印 ✓/✗ 并汇总。"""

    def __init__(self, title):
        self.title = title
        self.failed = []

    def ok(self, name, cond, detail=""):
        print(("  ✓ " if cond else "  ✗ ") + name + ("" if cond or not detail else f"  [{detail}]"))
        if not cond:
            self.failed.append(name)
        return cond

    def done(self):
        print(f"[{self.title}] " + ("全部通过" if not self.failed else f"失败 {len(self.failed)}: {self.failed}"))
        return not self.failed
