# -*- coding: utf-8 -*-
"""检测规则的统一存储与判定（三类检测器共用一套写法）。

一条规则 = 名称 + 严重度 + 聚合范围 + 最少样本 + 条件列表。
条件 = 特征 + 运算符 + 阈值，全部成立才命中（all_of）。

和签名规则的区别只在"采集什么"：
    签名 = 报文里找正则；
    规则 = 先在会话/时间序列上算特征，再比较特征。

规则文件：data/rules/<detector>.yaml，页面里可增删改。
"""
from __future__ import annotations

from pathlib import Path

import yaml

RULES_DIR = Path(__file__).resolve().parents[2] / "data" / "rules"

OPS = (">=", "<=", ">", "<", "==", "!=")


def _path(det: str) -> Path:
    return RULES_DIR / f"{det}.yaml"


# ---------------- 特征字典（每个检测器一套） ----------------
FEATURES = {
    "behavior": {
        "n": ("请求次数", "这一组（来源或来源+目标）的请求条数"),
        "span_s": ("时间跨度（秒）", "首包到末包隔了多久"),
        "mean_gap": ("平均间隔（秒）", "相邻请求的平均时间差"),
        "cv": ("间隔波动比", "间隔标准差/平均值；越小越规律"),
        "mode_share": ("最常见间隔占比", "同一间隔反复出现的比例"),
        "distinct_targets": ("不同目标数", "去重后的 URI 数量"),
        "target_share": ("最大单一目标占比", "打得最狠的那个 URI 占多少"),
        "diversity": ("路径多样性", "不同 URI 数 / 请求数"),
        "resp_len_mean": ("响应体平均长度", "字节"),
        "resp_len_cv": ("响应体长度波动比", "固定长度回连时接近 0"),
        "req_body_mean": ("请求体平均长度", "字节"),
        "body_len_cv": ("请求体长度波动比", "外传/回连常见接近 0"),
        "ratio_404": ("404 占比", "0–1"),
        "ratio_4xx": ("4xx 占比", "0–1"),
        "distinct_ua": ("不同 UA 数", "同一脚本通常只有一个 UA"),
        "peak_per_window": ("窗口内峰值请求数", "最密的一段时间里打了多少次"),
        "up_bytes": ("上行体总量（字节）", "该组请求体合计，载荷口径不含头部"),
        "down_bytes": ("下行体总量（字节）", "该组响应体合计，载荷口径不含头部"),
        "updown_ratio": ("上下行比", "上行体/下行体；远大于1疑似外传，远小于1疑似下载"),
    },
    "protocol_anom": {
        "header_count": ("请求头个数", "少到 3 个以下通常是 curl/wget 一类"),
        "ua_len": ("UA 长度（字符）", "超长 UA 常见于溢出尝试或畸形客户端"),
        "has_ctl": ("头部含控制字符", "1=有 \\r\\n\\x00，0=没有（头部注入特征）"),
        "method_ok": ("方法在白名单", "1=常见方法，0=非常规方法"),
        "uri_len": ("URI 长度（字符）", "超长 URI 常见于注入/溢出"),
        "body_bytes": ("请求体长度（字节）", ""),
    },
    "correlation": {
        "sig_count": ("规则命中条数", "该 IP 的签名命中数"),
        "beh_count": ("行为统计条数", "该 IP 的行为规则命中数"),
        "proto_count": ("协议异常条数", "该 IP 的协议异常命中数"),
        "heur_count": ("启发式条数", "该 IP 的启发式命中数"),
        "rep_count": ("情报命中条数", "该 IP 的情报库命中数"),
        "det_kinds": ("命中检测器类数", "有几类检测器在这个 IP 上报了东西"),
        "total": ("命中总条数", "所有检测器加起来多少条"),
    },
    "heuristic": {
        "no_ua": ("无 User-Agent", "1=没有 UA"),
        "tool_ua": ("工具类 UA", "1=UA 命中了工具清单"),
        "few_headers": ("请求头过少", "1=少于 4 个"),
        "special_ratio": ("特殊符号占比", "引号/百分号/分号等占 URI 的比例"),
        "sensitive_path": ("敏感路径", "1=命中敏感路径清单"),
        "post_dynamic": ("POST 动态脚本", "1=POST 到 .php/.jsp 等"),
        "is_4xx": ("4xx 状态", "1=4xx"),
        "uri_len": ("URI 长度（字符）", ""),
    },
}

# ---------------- 默认规则 ----------------
DEFAULTS = {
    "correlation": [
        {"name": "扫描后打点（行为+签名）", "severity": "高危", "scope": "ip",
         "min_samples": 1, "score": 70,
         "all_of": [{"f": "beh_count", "op": ">=", "v": 1},
                    {"f": "sig_count", "op": ">=", "v": 1}]},
        {"name": "多类叠加（≥3 类检测器）", "severity": "高危", "scope": "ip",
         "min_samples": 1, "score": 60,
         "all_of": [{"f": "det_kinds", "op": ">=", "v": 3}]},
        {"name": "情报命中且已有攻击特征", "severity": "严重", "scope": "ip",
         "min_samples": 1, "score": 90,
         "all_of": [{"f": "rep_count", "op": ">=", "v": 1},
                    {"f": "sig_count", "op": ">=", "v": 1}]},
    ],
    "behavior": [
        {"id": "beacon_http", "name": "周期心跳（固定间隔回连）", "severity": "高危",
         "scope": "ip_target", "min_samples": 10,
         "all_of": [{"f": "cv", "op": "<=", "v": 0.15},
                    {"f": "mode_share", "op": ">=", "v": 0.7},
                    {"f": "mean_gap", "op": "<=", "v": 3600}]},
        {"id": "fixed_len_poll", "name": "定长轮询（响应长度几乎不变）", "severity": "中危",
         "scope": "ip_target", "min_samples": 20,
         "all_of": [{"f": "resp_len_cv", "op": "<=", "v": 0.05},
                    {"f": "mean_gap", "op": "<=", "v": 3600}]},
        {"id": "burst_scan", "name": "高频盲试（扫描/爆破）", "severity": "高危",
         "scope": "ip", "min_samples": 100,
         "all_of": [{"f": "peak_per_window", "op": ">=", "v": 100},
                    {"f": "ratio_404", "op": ">=", "v": 0.8}]},
        {"id": "slow_probe", "name": "低速探测（长时间盲试）", "severity": "中危",
         "scope": "ip", "min_samples": 30,
         "all_of": [{"f": "ratio_404", "op": ">=", "v": 0.8},
                    {"f": "span_s", "op": ">=", "v": 300},
                    {"f": "mean_gap", "op": ">=", "v": 30}]},
        {"id": "fixed_body_upload", "name": "定长上报（疑似外传/回连）", "severity": "中危",
         "scope": "ip_target", "min_samples": 10,
         "all_of": [{"f": "req_body_mean", "op": ">=", "v": 256},
                    {"f": "body_len_cv", "op": "<=", "v": 0.05}]},
    ],
    "protocol_anom": [
        {"id": "few_headers", "name": "请求头数量异常偏少", "severity": "中危",
         "scope": "session", "min_samples": 1,
         "all_of": [{"f": "header_count", "op": "<", "v": 4},
                    {"f": "header_count", "op": ">", "v": 0}]},
        {"id": "long_ua", "name": "User-Agent 长度异常", "severity": "高危",
         "scope": "session", "min_samples": 1,
         "all_of": [{"f": "ua_len", "op": ">", "v": 512}]},
        {"id": "ctl_char", "name": "请求头含控制字符（注入特征）", "severity": "高危",
         "scope": "session", "min_samples": 1,
         "all_of": [{"f": "has_ctl", "op": "==", "v": 1}]},
        {"id": "bad_method", "name": "非常规 HTTP 方法", "severity": "中危",
         "scope": "session", "min_samples": 1,
         "all_of": [{"f": "method_ok", "op": "==", "v": 0}]},
        {"id": "huge_uri", "name": "URI 超长（疑似注入/溢出）", "severity": "中危",
         "scope": "session", "min_samples": 1,
         "all_of": [{"f": "uri_len", "op": ">", "v": 2048}]},
    ],
    "heuristic": [
        {"id": "h_no_ua", "name": "无 UA", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 20,
         "all_of": [{"f": "no_ua", "op": "==", "v": 1}]},
        {"id": "h_tool_ua", "name": "工具类 UA", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 25,
         "all_of": [{"f": "tool_ua", "op": "==", "v": 1}]},
        {"id": "h_few_headers", "name": "请求头过少", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 20,
         "all_of": [{"f": "few_headers", "op": "==", "v": 1}]},
        {"id": "h_special", "name": "特殊符号密度高", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 15,
         "all_of": [{"f": "special_ratio", "op": ">", "v": 0.08}]},
        {"id": "h_sensitive", "name": "敏感路径", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 15,
         "all_of": [{"f": "sensitive_path", "op": "==", "v": 1}]},
        {"id": "h_post_dyn", "name": "POST 动态脚本", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 10,
         "all_of": [{"f": "post_dynamic", "op": "==", "v": 1}]},
        {"id": "h_4xx", "name": "4xx 状态", "severity": "信息", "scope": "session",
         "min_samples": 1, "score": 10,
         "all_of": [{"f": "is_4xx", "op": "==", "v": 1}]},
    ],
}

# 有规则可编辑的检测器
RULE_DETECTORS = ("behavior", "protocol_anom", "heuristic", "correlation")


def _ensure(det: str):
    p = _path(det)
    if not p.exists():
        RULES_DIR.mkdir(parents=True, exist_ok=True)
        p.write_text(
            yaml.safe_dump({"rules": DEFAULTS.get(det, [])}, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )


def load_rules(det: str) -> list[dict]:
    _ensure(det)
    try:
        data = yaml.safe_load(_path(det).read_text(encoding="utf-8")) or {}
    except Exception:
        return list(DEFAULTS.get(det, []))
    return [r for r in (data.get("rules") or []) if isinstance(r, dict) and r.get("name")]


def save_rules(det: str, rules: list[dict]) -> int:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    _path(det).write_text(
        yaml.safe_dump({"rules": rules}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return len(rules)


def _cmp(actual, op, expect) -> bool:
    try:
        a, b = float(actual), float(expect)
    except (TypeError, ValueError):
        return False
    return {
        ">=": a >= b, "<=": a <= b, ">": a > b,
        "<": a < b, "==": abs(a - b) < 1e-9, "!=": abs(a - b) >= 1e-9,
    }.get(op, False)


def match(features: dict, rule: dict, det: str = "behavior") -> tuple[bool, list[str]]:
    """返回 (是否命中, 每条条件的人话描述)。"""
    checks = rule.get("all_of") or []
    if not checks:
        return False, []
    detail = []
    for c in checks:
        f, op, v = c.get("f"), c.get("op"), c.get("v")
        label = FEATURES.get(det, {}).get(f, (f, ""))[0]
        actual = features.get(f)
        if actual is None:
            return False, []
        ok = _cmp(actual, op, v)
        detail.append(f"{label} {actual} {op} {v}")
        if not ok:
            return False, detail
    return True, detail
