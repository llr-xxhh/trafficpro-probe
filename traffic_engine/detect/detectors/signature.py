# -*- coding: utf-8 -*-
"""签名检测适配器：把 Rust 引擎的规则命中转成 Finding 供合并展示。

数据源选择：dangers（http_sessions.dangers）而非 alerts 表。
理由：dangers 与 alerts 是同一次规则扫描的两种落库形式（dangers 按会话聚合、
alerts 平铺），数据等价；但 alerts 无会话外键，dangers 挂在会话上（含 pair_id），
风险页"点击行回看会话"依赖 pair_id，故本适配器从 dangers 读。
"""
import json

from ..base import BaseDetector


class SignatureAdapter(BaseDetector):
    id = "signature"
    label = "规则命中检测器"
    stage = 4
    kinds = ("payload", "header")

    def available(self, ctx) -> bool:
        return True

    def detect(self, task_id: str, ctx) -> list:
        cur = ctx.storage.conn.execute(
            "SELECT pair_id, method, uri, client_ip, request_time, dangers "
            "FROM http_sessions WHERE task_id=? AND danger_count>0", (task_id,))
        out = []
        for r in cur.fetchall():
            try:
                dangers = json.loads(r["dangers"] or "[]")
            except Exception:
                continue
            for dg in dangers:
                out.append(self.make(
                    kind="payload",
                    severity=dg.get("severity", "中危"),
                    title=f"规则命中: {dg.get('rule_name') or 'unknown'}",
                    entity_type="ip", entity=r["client_ip"] or "",
                    session_id=str(r["pair_id"] or ""),
                    evidence=(dg.get("matched") or dg.get("context") or "")[:200],
                    meta={"rule_type": dg.get("rule_type"), "uri": r["uri"],
                          "context": dg.get("context")},
                ))
        return out
