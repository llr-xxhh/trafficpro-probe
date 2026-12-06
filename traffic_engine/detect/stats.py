# -*- coding: utf-8 -*-
"""检测器公共统计层。

检测器不该各写一套 group by：这里把"时间解析、分钟分桶、状态码比例、间隔序列"
做成纯函数，入参统一是 ctx.sessions(task_id) 出来的轻字段列表。
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from statistics import mean, stdev

_TIME_FMTS = ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S")


def parse_ts(raw):
    """request_time 是文本（'2025-05-06 14:35:59.537'），解析失败返回 None。"""
    if not raw:
        return None
    s = str(raw).strip()
    for fmt in _TIME_FMTS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def minute_key(dt) -> str:
    """分钟粒度分桶键（'2025-05-06 14:35'）。"""
    return dt.strftime("%Y-%m-%d %H:%M")


def bucket_counts(sessions, unit_sec: int = 60, ip_key: str = "client_ip"):
    """按 (IP, 时间窗) 聚合请求数。

    Returns: dict[(ip, bucket_str)] = count
    时间窗用「从任务起点开始的固定窗口」而不是自然分钟，
    避免 59s / 61s 跨分钟被算成两桶。
    """
    rows = []
    t0 = None
    for s in sessions:
        dt = parse_ts(s.get("request_time"))
        ip = s.get(ip_key)
        if not dt or not ip:
            continue
        if t0 is None or dt < t0:
            t0 = dt
        rows.append((ip, dt))
    out: Counter = Counter()
    for ip, dt in rows:
        idx = int((dt - t0).total_seconds() // max(1, unit_sec))
        out[(ip, idx)] += 1
    return out


def top_buckets(sessions, unit_sec: int = 60, threshold: int = 100, ip_key: str = "client_ip"):
    """超过阈值的 (IP, 窗口) 列表，按次数降序。[(ip, count, window_index)]"""
    counts = bucket_counts(sessions, unit_sec, ip_key)
    hit = [(ip, c, idx) for (ip, idx), c in counts.items() if c >= threshold]
    hit.sort(key=lambda x: -x[1])
    return hit


def status_ratio(sessions, ip_key: str = "client_ip"):
    """每个 IP 的 (404 数, 总数)。返回 dict[ip] = (miss, total)。"""
    acc = defaultdict(lambda: [0, 0])
    for s in sessions:
        ip = s.get(ip_key)
        if not ip:
            continue
        acc[ip][1] += 1
        if str(s.get("status_code") or "").startswith("404"):
            acc[ip][0] += 1
    return {ip: (v[0], v[1]) for ip, v in acc.items()}


def intervals_for(sessions, field: str = "uri"):
    """按 (client_ip, field) 分组，返回每组相邻请求的时间间隔（秒）列表。"""
    groups = defaultdict(list)
    for s in sessions:
        dt = parse_ts(s.get("request_time"))
        key = (s.get("client_ip"), s.get(field) or "")
        if not dt or not key[0]:
            continue
        groups[key].append(dt)
    out = {}
    for key, times in groups.items():
        times.sort()
        gaps = [(times[i + 1] - times[i]).total_seconds() for i in range(len(times) - 1)]
        if gaps:
            out[key] = gaps
    return out


def coefficient_of_variation(values) -> float:
    """变异系数 std/mean；样本 < 2 或均值为 0 时返回 999（视为不规律）。"""
    if len(values) < 2:
        return 999.0
    m = mean(values)
    if m <= 0:
        return 999.0
    return stdev(values) / m


def quantile(values, q: float) -> float:
    """简单分位数（线性插值），用于基线而不是硬阈值。"""
    if not values:
        return 0.0
    data = sorted(values)
    pos = (len(data) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(data) - 1)
    frac = pos - lo
    return data[lo] * (1 - frac) + data[hi] * frac


def interval_features(times):
    """一串时间点 → 描述"节奏"的特征（行为判定靠组合，不靠单个数字）。

    返回：次数、跨度、平均/中位间隔、标准差、变异系数 CV、最常见间隔及其占比、
    突发度 burstiness（Goh-Barabási：(σ-μ)/(σ+μ)，接近 -1 表示极规律，
    接近 1 表示成簇爆发）。
    """
    ts = sorted(times)
    n = len(ts)
    if n < 2:
        return {"n": n, "span_s": 0.0}
    gaps = [(ts[i + 1] - ts[i]).total_seconds() for i in range(n - 1)]
    avg = mean(gaps)
    sd = stdev(gaps) if len(gaps) > 1 else 0.0
    med = sorted(gaps)[len(gaps) // 2]
    # 最常见间隔：按 1 秒粒度归并，统计占比——心跳通常是"同一个间隔反复出现"
    buckets = Counter(round(g, 0) for g in gaps)
    mode_gap, mode_cnt = buckets.most_common(1)[0]
    return {
        "n": n,
        "span_s": round((ts[-1] - ts[0]).total_seconds(), 1),
        "mean_gap": round(avg, 2),
        "median_gap": round(med, 2),
        "std_gap": round(sd, 2),
        "cv": round(sd / avg, 3) if avg > 0 else 999,
        "mode_gap": mode_gap,
        "mode_share": round(mode_cnt / len(gaps), 3),
        "burstiness": round((sd - avg) / (sd + avg), 3) if (sd + avg) > 0 else 0,
        "min_gap": round(min(gaps), 2),
        "max_gap": round(max(gaps), 2),
    }


def per_ip_times(sessions, ip_key="client_ip"):
    """{ip: [datetime, ...]}（按 IP 汇总，供节奏特征用）。"""
    out = defaultdict(list)
    for s in sessions:
        dt = parse_ts(s.get("request_time"))
        ip = s.get(ip_key)
        if dt and ip:
            out[ip].append(dt)
    return out


def per_key_times(sessions, extra_field="uri", ip_key="client_ip"):
    """{(ip, 目标): [datetime, ...]}，用于"同一来源固定打同一目标"的心跳判定。"""
    out = defaultdict(list)
    for s in sessions:
        dt = parse_ts(s.get("request_time"))
        ip = s.get(ip_key)
        if dt and ip:
            out[(ip, s.get(extra_field) or "")].append(dt)
    return out


def path_diversity(sessions, ip_key="client_ip"):
    """每个 IP 的路径多样性：unique_uri / 总请求（越高越像扫描枚举）。"""
    acc = defaultdict(lambda: [set(), 0])
    for s in sessions:
        ip = s.get(ip_key)
        if not ip:
            continue
        acc[ip][0].add((s.get("uri") or s.get("url") or "")[:200])
        acc[ip][1] += 1
    return {ip: (len(u), t, len(u) / max(t, 1)) for ip, (u, t) in acc.items()}
