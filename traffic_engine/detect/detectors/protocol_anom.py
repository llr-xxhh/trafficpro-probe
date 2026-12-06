# -*- coding: utf-8 -*-
"""协议异常检测：规则制，判定条件可编辑。

每条规则 = 一组「特征 比较 阈值」，全部成立才命中：
    请求头个数 < 4                → 脚本/工具特征
    UA 长度 > 512                 → 畸形/溢出尝试
    头部含控制字符 == 1           → 头部注入
    方法在白名单 == 0             → 非常规方法
    URI 长度 > 2048               → 注入/溢出尝试

规则文件 data/rules/protocol_anom.yaml，页面可增删改。
命中按 (来源 IP, 规则) 聚合，避免同一问题逐条刷屏。
"""
from collections import defaultdict

from ..base import BaseDetector
from ..headers import session_headers
from .. import lists
from .. import rules_store


class ProtocolAnomalyDetector(BaseDetector):
    id = "protocol_anom"
    label = "协议异常检测器"
    stage = 3
    kinds = ("protocol", "header")
    level = 1
    version = 3
    requires = ("req_headers", "client_ip", "method", "uri")

    def detect(self, task_id: str, ctx) -> list:
        max_findings = int(self.p("max_findings", 30))
        rules = rules_store.load_rules("protocol_anom")
        agg = defaultdict(lambda: {"count": 0, "sample": "", "detail": []})

        for s in ctx.sessions(task_id):
            ip = s.get("client_ip") or ""
            if not ip:
                continue
            feats = self._features(s)
            for rule in rules:
                ok, detail = rules_store.match(feats, rule, "protocol_anom")
                if not ok:
                    continue
                slot = agg[(ip, rule["name"])]
                slot["count"] += 1
                slot["detail"] = detail
                slot["severity"] = rule.get("severity") or "中危"
                if not slot["sample"]:
                    slot["sample"] = f"{(s.get('method') or '')} {(s.get('uri') or '')}"[:160]

        out = []
        for (ip, name), info in sorted(agg.items(), key=lambda kv: -kv[1]["count"])[:max_findings]:
            out.append(self.make(
                kind="protocol", severity=info.get("severity", "中危"),
                title=name,
                entity_type="ip", entity=ip,
                evidence=(f"命中 {info['count']} 次 · 条件：" + " · ".join(info["detail"]) +
                          f" · 样例 {info['sample']}"),
                meta={"ip": ip, "rule": name, "count": info["count"]},
            ))
        return out

    @staticmethod
    def _features(s) -> dict:
        hdrs = session_headers(s.get("req_headers"))
        ua = hdrs.get("user-agent", "")
        ctl = any(("\r" in v) or ("\n" in v) or ("\x00" in v) for v in hdrs.values())
        method = (s.get("method") or "").upper()
        allowed = {m.upper() for m in lists.get("allowed_methods")}
        uri = s.get("uri") or s.get("url") or ""
        return {
            "header_count": len(hdrs),
            "ua_len": len(ua),
            "has_ctl": 1 if ctl else 0,
            "method_ok": 1 if (not method or method in allowed) else 0,
            "uri_len": len(uri),
            "body_bytes": int(s.get("req_body_size") or 0),
        }
