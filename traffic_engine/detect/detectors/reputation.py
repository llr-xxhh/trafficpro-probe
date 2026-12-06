# -*- coding: utf-8 -*-
"""信誉检测：离线黑名单比对（IP 段 / 精确 IP / 域名）。

黑名单文件：data/intel/ 下任意 .txt，每行一条（# 开头为注释）：
    1.2.3.4              # 精确 IP
    5.6.7.0/24           # CIDR 段
    evil.example.com     # 域名（对 Host / URL 域名精确匹配）
来源建议：FireHOL IPLists 等开源离线威胁情报汇总，定期人工更新。

检测逻辑：对任务全部会话的 client_ip 与 Host 域名比对黑名单，命中出 Finding。
TODO(增强)：文件哈希库、URL 路径库、CNAME 关联。
"""
import ipaddress
from pathlib import Path

from ..base import BaseDetector
from ..headers import session_headers

INTEL_DIR = Path(__file__).resolve().parents[3] / "data" / "intel"


class ReputationDetector(BaseDetector):
    id = "reputation"
    label = "情报比对检测器"
    stage = 4
    kinds = ("header", "payload")

    def __init__(self):
        self._loaded = None   # (mtime_max, ip_nets, domains)

    # ---- 黑名单加载 ----
    def _load(self):
        files = sorted(INTEL_DIR.glob("*.txt")) if INTEL_DIR.is_dir() else []
        if not files:
            return None
        mtime = max(f.stat().st_mtime for f in files)
        if self._loaded and self._loaded[0] == mtime:
            return self._loaded
        nets, domains = [], set()
        for f in files:
            for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    domains.add(line.lower())
        self._loaded = (mtime, nets, domains)
        return self._loaded

    def available(self, ctx) -> bool:
        return self._load() is not None

    # ---- 比对 ----
    def _ip_hit(self, ip_str, nets):
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(ip in n for n in nets)

    def detect(self, task_id: str, ctx) -> list:
        loaded = self._load()
        if not loaded:
            return []
        _, nets, domains = loaded
        out, seen = [], set()
        for s in ctx.sessions(task_id):
            hits = []
            if s.get("client_ip") and self._ip_hit(s["client_ip"], nets):
                hits.append(f"源 IP {s['client_ip']} 在黑名单")
            host = session_headers(s.get("req_headers")).get("host", "").lower().split(":")[0]
            if host and host in domains:
                hits.append(f"目标域名 {host} 在黑名单")
            if not hits:
                continue
            key = (s.get("client_ip"), host)
            if key in seen:      # 同源同目标聚合，不逐会话刷屏
                continue
            seen.add(key)
            out.append(self.make(
                kind="header",
                severity="高危",
                title="信誉命中: " + "；".join(hits),
                entity_type="ip", entity=s.get("client_ip") or host,
                session_id=str(s.get("pair_id") or s.get("id") or ""),
                evidence=f"{s.get('method','')} {s.get('url','')}"[:200],
                meta={"host": host, "list_dir": str(INTEL_DIR)},
            ))
        return out
