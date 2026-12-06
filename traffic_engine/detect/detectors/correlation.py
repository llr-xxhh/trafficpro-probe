# -*- coding: utf-8 -*-
"""关联分析：把同一 IP 的多类命中串成"事件"，规则可编辑（和三类检测器同一套写法）。

判定完全由 data/rules/correlation.yaml 决定，默认三条：
  - 扫描后打点：行为统计 ≥1 且 签名 ≥1
  - 多类叠加：命中检测器类数 ≥3
  - 情报命中且已有攻击特征：情报 ≥1 且 签名 ≥1
条件写成"特征 + 运算符 + 阈值"，页面上可增删改。

数据源是 findings 表（同 Stage 最后跑，pipeline 已保证）。
"""
from collections import defaultdict

from ..base import BaseDetector
from ..rules_store import load_rules, match

NAMES = {
    "signature": "规则命中", "behavior": "行为统计",
    "protocol_anom": "协议异常", "heuristic": "启发式", "reputation": "情报",
}


class CorrelationDetector(BaseDetector):
    id = "correlation"
    label = "关联分析检测器"
    stage = 4
    kinds = ("context",)

    def _features(self, items) -> dict:
        counts = defaultdict(int)
        for i in items:
            counts[i["detector"]] += 1
        return {
            "sig_count": counts.get("signature", 0),
            "beh_count": counts.get("behavior", 0),
            "proto_count": counts.get("protocol_anom", 0),
            "heur_count": counts.get("heuristic", 0),
            "rep_count": counts.get("reputation", 0),
            "det_kinds": len([k for k, v in counts.items() if v > 0]),
            "total": len(items),
        }

    def detect(self, task_id: str, ctx) -> list:
        rows = ctx.storage.conn.execute(
            "SELECT detector, severity, entity, entity_type, title, evidence, "
            "       session_id, created_at FROM findings "
            "WHERE task_id=? AND detector<>'correlation' AND entity_type='ip' AND entity<>''",
            (task_id,)).fetchall()
        rules = load_rules("correlation")
        if not rows or not rules:
            return []

        by_ip = defaultdict(list)
        for r in rows:
            by_ip[r["entity"]].append(r)

        out = []
        for ip, items in by_ip.items():
            feats = self._features(items)
            if feats["det_kinds"] < 2:      # 单一检测器刷屏不成链，任何规则都不该成立
                continue
            for rule in rules:
                ok, detail = match(feats, rule, "correlation")
                if not ok:
                    continue

                counts = defaultdict(int)
                titles, times = [], []
                for i in items:
                    counts[i["detector"]] += 1
                    if len(titles) < 6 and i["title"] not in titles:
                        titles.append(i["title"])
                    if i["created_at"]:
                        times.append(i["created_at"])
                chain = " + ".join(f"{NAMES.get(k, k)}×{counts[k]}" for k in sorted(counts))
                span = f"{min(times)} ~ {max(times)}" if times else ""
                evidence = (f"{ip} 命中规则「{rule['name']}」：{'；'.join(detail)}。"
                            f"链上：{chain}" + (f"；时间跨度 {span}" if span else "")
                            + "；样例：" + "、".join(titles[:4]))

                best = max(items, key=lambda i: len(i["severity"] or ""))
                out.append(self.make(
                    kind="context",
                    severity=rule.get("severity") or "高危",
                    title=f"{rule['name']}：{ip}",
                    entity_type="ip", entity=ip,
                    session_id=best["session_id"] or "",
                    evidence=evidence,
                    meta={"rule": rule["name"], "conditions": detail,
                          "features": feats, "samples": titles, "span": span},
                    score=rule.get("score"),
                ))
        return out
