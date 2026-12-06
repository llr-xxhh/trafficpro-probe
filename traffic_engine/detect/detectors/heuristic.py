# -*- coding: utf-8 -*-
"""启发式评分：规则制打分，条件与分值都能改。

和另外两个检测器的关系：
- 协议异常 / 行为统计：命中就报；
- 启发式：每条规则命中只**加分**（分值写在规则里），同一个会话累加，
  达到阈值才报 —— 因为单看任何一条都不算证据。

规则文件 data/rules/heuristic.yaml，页面可增删改：名称、条件、分值。
按来源 IP 聚合：取该 IP 单会话的最高分，附「命中了哪些规则、各多少分」。
"""
from ..base import BaseDetector
from ..headers import session_headers
from .. import lists
from .. import rules_store


class HeuristicDetector(BaseDetector):
    id = "heuristic"
    label = "启发式评分检测器"
    stage = 4
    kinds = ("payload", "behavior", "protocol", "header", "context")
    level = 1
    max_level = 2
    version = 3
    requires = ("req_headers", "client_ip", "uri")

    def detect(self, task_id: str, ctx) -> list:
        threshold = int(self.p("threshold", 60))
        limit = int(self.p("max_findings", 30))
        rules = rules_store.load_rules("heuristic")

        best = {}
        for s in ctx.sessions(task_id):
            ip = s.get("client_ip") or ""
            if not ip:
                continue
            feats = self._features(s)
            score, hits = 0, []
            for rule in rules:
                ok, _detail = rules_store.match(feats, rule, "heuristic")
                if not ok:
                    continue
                w = float(rule.get("score") or 0)
                score += w
                hits.append({"name": rule["name"], "score": w})
            if score <= 0:
                continue
            cur = best.get(ip)
            if not cur or score > cur["score"]:
                best[ip] = {"score": score, "hits": hits,
                            "uri": (s.get("uri") or s.get("url") or "")[:120]}

        out = []
        for ip, info in sorted(best.items(), key=lambda kv: -kv[1]["score"])[:limit]:
            if info["score"] < threshold:
                continue
            detail = " + ".join(f"{h['name']}({h['score']:.0f})" for h in info["hits"])
            out.append(self.make(
                kind="context",
                severity=self.severity_from_score(info["score"]),
                score=info["score"],
                title="启发式命中（多条件叠加）",
                entity_type="ip", entity=ip,
                evidence=(f"{ip} 得分 {info['score']:.0f}（阈值 {threshold}）：{detail}；"
                          f"样例 {info['uri']}"),
                meta={"ip": ip, "score": info["score"], "hits": info["hits"]},
            ))
        return out

    @staticmethod
    def _features(s) -> dict:
        hdrs = session_headers(s.get("req_headers"))
        ua = hdrs.get("user-agent", "")
        uri = s.get("uri") or s.get("url") or ""
        low = uri.lower()
        method = (s.get("method") or "").upper()
        status = str(s.get("status_code") or "")

        special = sum(uri.count(c) for c in "'\"%#;`")
        tool_ua = any(k in ua.lower() for k in lists.get("tool_ua"))
        sensitive = any(p in low for p in lists.get("sensitive_paths"))
        dyn = any(low.endswith(e) or (e + "?") in low for e in lists.get("dynamic_ext"))
        return {
            "no_ua": 1 if not ua else 0,
            "tool_ua": 1 if tool_ua else 0,
            "few_headers": 1 if 0 < len(hdrs) < 4 else 0,
            "special_ratio": round(special / max(len(uri), 1), 3),
            "sensitive_path": 1 if sensitive else 0,
            "post_dynamic": 1 if (method == "POST" and dyn) else 0,
            "is_4xx": 1 if status.startswith("4") else 0,
            "uri_len": len(uri),
        }
