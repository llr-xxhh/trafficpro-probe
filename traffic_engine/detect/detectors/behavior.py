# -*- coding: utf-8 -*-
"""行为统计检测：把"一种行为"写成一条规则，跑在特征向量上。

思路（和签名检测对照）：
    签名：报文 → 正则匹配 → 命中
    行为：一组会话 → 算特征（次数/间隔/长度/目标数/404…）→ 规则条件比较 → 命中

规则存在 data/rules/behavior.yaml，页面里可增删改，不用改代码。
每条规则自带 name / severity / scope（按 IP 还是按 IP+目标）/ 条件列表。
命中后证据里列出**每条条件的实际值与阈值**，能直接看出"为什么算心跳"。
"""
from collections import defaultdict
from statistics import mean, stdev

from ..base import BaseDetector
from .. import stats
from .. import rules_store
from ..headers import session_headers


class BehaviorDetector(BaseDetector):
    id = "behavior"
    label = "行为统计检测器"
    stage = 3
    kinds = ("behavior",)
    level = 1
    max_level = 3
    version = 4
    requires = ("client_ip", "request_time", "uri")

    def detect(self, task_id: str, ctx) -> list:
        return self.detect_level1(task_id, ctx)

    def detect_level1(self, task_id, ctx) -> list:
        sessions = ctx.sessions(task_id)
        window = int(self.p("window_sec", 60))
        max_per_rule = int(self.p("max_per_rule", 20))

        groups = {
            "ip": defaultdict(list),
            "ip_target": defaultdict(list),
        }
        for s in sessions:
            ip = s.get("client_ip")
            if not ip:
                continue
            groups["ip"][ip].append(s)
            groups["ip_target"][(ip, (s.get("uri") or s.get("url") or "")[:120])].append(s)

        cache = {}
        out = []
        for rule in rules_store.load_rules("behavior"):
            min_n = int(rule.get("min_samples") or 1)
            scope = rule.get("scope") if rule.get("scope") in groups else "ip"
            hits = 0
            for key, rows in groups[scope].items():
                if len(rows) < min_n:
                    continue
                if key not in cache:
                    cache[key] = self._features(rows, window)
                feats = cache[key]
                ok, detail = rules_store.match(feats, rule, "behavior")
                if not ok:
                    continue
                ip = key[0] if isinstance(key, tuple) else key
                target = key[1] if isinstance(key, tuple) else ""
                out.append(self.make(
                    kind="behavior",
                    severity=rule.get("severity") or "中危",
                    title=rule.get("name") or rule.get("id") or "行为命中",
                    entity_type="ip", entity=ip,
                    evidence=(f"条件全中 → " + " · ".join(detail) +
                              (f" · 目标 {target}" if target else "")),
                    meta={"rule_id": rule.get("id"), "scope": scope, "ip": ip,
                          "target": target, "features": feats},
                ))
                hits += 1
                if hits >= max_per_rule:
                    break
        return out

    detect_level2 = detect_level1
    detect_level3 = detect_level1

    # ---- 特征计算（一组会话 → 一个特征向量）----
    @staticmethod
    def _features(rows, window_sec=60) -> dict:
        times = sorted(t for t in (stats.parse_ts(r.get("request_time")) for r in rows) if t)
        f = stats.interval_features(times) if times else {"n": 0}

        uris = [(r.get("uri") or r.get("url") or "")[:200] for r in rows]
        uniq = len(set(uris))
        top_share = max((uris.count(u) for u in set(uris)), default=0) / max(len(uris), 1)

        miss = sum(1 for r in rows if str(r.get("status_code") or "").startswith("404"))
        c4xx = sum(1 for r in rows if str(r.get("status_code") or "").startswith("4"))
        resp = [int(r.get("resp_body_size") or 0) for r in rows]
        body = [int(r.get("req_body_size") or 0) for r in rows]
        uas = {session_headers(r.get("req_headers")).get("user-agent", "") for r in rows}

        def _cv(vals):
            if not vals:
                return 999.0
            m = mean(vals)
            if m <= 0:
                return 999.0
            return round(stdev(vals) / m, 3) if len(vals) > 1 else 0.0

        # 滑动窗口峰值：最密的一段时间里打了多少次
        peak = 0
        left = 0
        for right in range(len(times)):
            while (times[right] - times[left]).total_seconds() > window_sec:
                left += 1
            peak = max(peak, right - left + 1)

        return {
            **f,
            "n": len(rows),
            "distinct_targets": uniq,
            "target_share": round(top_share, 3),
            "diversity": round(uniq / max(len(uris), 1), 3),
            "ratio_404": round(miss / max(len(rows), 1), 3),
            "ratio_4xx": round(c4xx / max(len(rows), 1), 3),
            "resp_len_mean": round(mean(resp), 1) if resp else 0,
            "resp_len_cv": _cv(resp),
            "req_body_mean": round(mean(body), 1) if body else 0,
            "body_len_cv": _cv(body),
            "distinct_ua": len(uas),
            "peak_per_window": peak,
            "up_bytes": sum(body),
            "down_bytes": sum(resp),
            "updown_ratio": round(sum(body) / max(sum(resp), 1), 2),
        }
