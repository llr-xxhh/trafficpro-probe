# -*- coding: utf-8 -*-
"""SQLite 存储适配器。表结构刻意保持"一表一主题"，便于未来切 MySQL 或拆分。"""
import json
import os
import re
import sqlite3
import time
from datetime import datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id            TEXT PRIMARY KEY,
    name          TEXT,
    pcap_path     TEXT,
    created_at    TEXT,
    session_count INTEGER DEFAULT 0,
    status        TEXT DEFAULT 'done'
);
CREATE TABLE IF NOT EXISTS http_sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id       TEXT,
    stream_id     TEXT,
    pair_id       TEXT,
    url           TEXT,
    uri           TEXT,
    method        TEXT,
    client_ip     TEXT,
    ip_location   TEXT,
    status_code   TEXT,
    response_phrase TEXT,
    http_version  TEXT,
    request_time  TEXT,
    request_in    INTEGER,
    response_in   INTEGER,
    req_headers   TEXT,
    resp_headers  TEXT,
    req_body_size INTEGER DEFAULT 0,
    req_body_text TEXT,
    req_body_binary INTEGER DEFAULT 0,
    resp_body_size INTEGER DEFAULT 0,
    resp_body_text TEXT,
    resp_body_binary INTEGER DEFAULT 0,
    completed     INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_task ON http_sessions(task_id);
CREATE INDEX IF NOT EXISTS idx_sessions_uri  ON http_sessions(uri);
CREATE INDEX IF NOT EXISTS idx_sessions_ip   ON http_sessions(client_ip);
CREATE TABLE IF NOT EXISTS rules (
    rule_id     TEXT PRIMARY KEY,
    name        TEXT,
    detection_location TEXT,
    rules       TEXT,
    severity    TEXT,
    enabled     INTEGER DEFAULT 1,
    source      TEXT DEFAULT 'custom'
);
"""

# 旧库迁移：给 http_sessions 补风险字段（幂等）
_MIGRATIONS = [
    "ALTER TABLE http_sessions ADD COLUMN danger_count INTEGER DEFAULT 0",
    "ALTER TABLE http_sessions ADD COLUMN dangers TEXT",
    "ALTER TABLE http_sessions ADD COLUMN req_body_hex TEXT",
    "ALTER TABLE tasks ADD COLUMN pcap_size INTEGER DEFAULT 0",
    "ALTER TABLE tasks ADD COLUMN packet_count INTEGER DEFAULT 0",
    "ALTER TABLE tasks ADD COLUMN parse_seconds REAL DEFAULT 0",
    "ALTER TABLE tasks ADD COLUMN alerts_count INTEGER DEFAULT 0",
]


def _dt(v):
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return str(v)


class SqliteStorage:
    def __init__(self, db_path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # 加固：busy_timeout 5s（等锁而非立即 database is locked）+
        # check_same_thread=False（livecap 后台线程与 Flask 主线程共享连接）。
        # 单连接在多线程下写操作靠 SQLite 自身锁串行化，配合 WAL 读写不互斥。
        self.conn = sqlite3.connect(self.db_path, timeout=5, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        # WAL：读不阻塞写、写不阻塞读，消除 Rust 解析写库与 Web 查询的锁竞争
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA synchronous=NORMAL")   # WAL 下安全且更快
        self.conn.executescript(SCHEMA)
        for stmt in _MIGRATIONS:
            try:
                self.conn.execute(stmt)
            except sqlite3.OperationalError:
                pass  # 字段已存在
        self.conn.commit()

    # ---- 任务 ----
    def begin_task(self, task_id: str, name: str, pcap_path: str):
        try:
            size = os.path.getsize(pcap_path)
        except OSError:
            size = 0
        self.conn.execute(
            "INSERT OR REPLACE INTO tasks (id,name,pcap_path,pcap_size,created_at,status) VALUES (?,?,?,?,?,?)",
            (task_id, name, pcap_path, size, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "running"),
        )
        self.conn.commit()

    def finish_task(self, task_id: str, session_count: int, status: str = "done",
                    parse_seconds: float = None, packet_count: int = None):
        sets, params = ["session_count=?", "status=?"], [session_count, status]
        if parse_seconds is not None:
            sets.append("parse_seconds=?"); params.append(round(parse_seconds, 1))
        if packet_count is not None:
            sets.append("packet_count=?"); params.append(packet_count)
        params.append(task_id)
        self.conn.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id=?", params)
        self.conn.commit()

    def list_tasks(self):
        cur = self.conn.execute("SELECT * FROM tasks ORDER BY created_at DESC")
        return [dict(r) for r in cur.fetchall()]

    def delete_task(self, task_id: str) -> int:
        """删除任务及其全部会话，返回删除的会话数；随后 VACUUM 回收磁盘。"""
        cur = self.conn.execute("SELECT COUNT(*) FROM http_sessions WHERE task_id=?", (task_id,))
        n = cur.fetchone()[0]
        self.conn.execute("DELETE FROM http_sessions WHERE task_id=?", (task_id,))
        self.conn.execute("DELETE FROM tasks WHERE id=?", (task_id,))
        self.conn.commit()
        self.conn.isolation_level = None      # VACUUM 不能在事务里
        try:
            self.conn.execute("VACUUM")
        finally:
            self.conn.isolation_level = "DEFERRED"
        return n

    # ---- 会话 ----
    _SESSION_SQL = """INSERT INTO http_sessions
               (task_id,stream_id,pair_id,url,uri,method,client_ip,ip_location,
                status_code,response_phrase,http_version,request_time,request_in,response_in,
                req_headers,resp_headers,req_body_size,req_body_text,req_body_binary,req_body_hex,
                resp_body_size,resp_body_text,resp_body_binary,completed,
                danger_count,dangers)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""

    @staticmethod
    def _session_row(task_id: str, s: dict):
        dangers = s.get("dangers") or []
        return (
            task_id, s.get("stream_id"), s.get("pair_id"), s.get("url"), s.get("uri"),
            s.get("method"), s.get("client_ip"), s.get("ip_location"),
            s.get("status_code"), s.get("response_phrase"), s.get("http_version"),
            _dt(s.get("request_time")), s.get("request_in"), s.get("response_in"),
            json.dumps(s.get("req_headers") or {}, ensure_ascii=False),
            json.dumps(s.get("resp_headers") or {}, ensure_ascii=False),
            s.get("req_body_size") or 0, s.get("req_body_text"),
            1 if s.get("req_body_binary") else 0,
            s.get("req_body_hex"),
            s.get("resp_body_size") or 0, s.get("resp_body_text"),
            1 if s.get("resp_body_binary") else 0,
            1 if s.get("completed") else 0,
            len(dangers),
            json.dumps(dangers, ensure_ascii=False) if dangers else None,
        )

    def write_session(self, task_id: str, s: dict):
        self.conn.execute(self._SESSION_SQL, self._session_row(task_id, s))

    def write_sessions(self, task_id: str, rows: list):
        """批量写会话（executemany），大包解析时的主要写入提速手段。"""
        if rows:
            self.conn.executemany(self._SESSION_SQL, [self._session_row(task_id, s) for s in rows])

    def commit(self):
        self.conn.commit()

    def _session_where(self, task_id: str, keyword: str = None, risk: bool = False):
        where, params = "task_id=?", [task_id]
        if keyword:
            kw = f"%{keyword}%"
            where += " AND (uri LIKE ? OR url LIKE ? OR client_ip LIKE ? OR req_body_text LIKE ? OR resp_body_text LIKE ?)"
            params += [kw, kw, kw, kw, kw]
        if risk:
            where += " AND danger_count > 0"
        return where, params

    def count_sessions(self, task_id: str, keyword: str = None, risk: bool = False) -> int:
        where, params = self._session_where(task_id, keyword, risk)
        return self.conn.execute(
            f"SELECT COUNT(*) FROM http_sessions WHERE {where}", params
        ).fetchone()[0]

    def show_sessions(self, task_id: str, limit: int = 20, offset: int = 0,
                      keyword: str = None, risk: bool = False):
        where, params = self._session_where(task_id, keyword, risk)
        cur = self.conn.execute(
            f"""SELECT pair_id,method,uri,status_code,client_ip,ip_location,
                      request_time,req_body_size,resp_body_size,completed,danger_count
               FROM http_sessions WHERE {where} ORDER BY id LIMIT ? OFFSET ?""",
            (*params, limit, offset),
        )
        return [dict(r) for r in cur.fetchall()]

    def get_session_bodies(self, task_id: str, pair_id: str):
        cur = self.conn.execute(
            "SELECT * FROM http_sessions WHERE task_id=? AND pair_id=?",
            (task_id, pair_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None

    def iter_dangers(self, task_id: str) -> list:
        """该任务所有有规则命中的会话原始行（dangers 为 JSON 字符串，调用方自行解析）。"""
        cur = self.conn.execute(
            "SELECT pair_id, method, uri, client_ip, request_time, danger_count, dangers "
            "FROM http_sessions WHERE task_id=? AND danger_count>0 ORDER BY id", (task_id,))
        return [dict(r) for r in cur.fetchall()]

    def risk_overview(self, task_id: str) -> list:
        """风险聚合：[(rule_id, 规则名, 最高严重度, 次数)]，按严重度+次数排序。"""
        order = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息": 4}
        agg = {}
        for r in self.conn.execute(
            "SELECT dangers FROM http_sessions WHERE task_id=? AND dangers IS NOT NULL",
            (task_id,),
        ):
            for d in json.loads(r["dangers"]):
                key = (d.get("rule_type"), d.get("rule_name"))
                item = agg.setdefault(key, {"rule_type": key[0], "rule_name": key[1],
                                            "severity": d.get("severity", "中危"), "count": 0})
                item["count"] += 1
                if order.get(d.get("severity", ""), 5) < order.get(item["severity"], 5):
                    item["severity"] = d.get("severity")
        return sorted(agg.values(), key=lambda x: (order.get(x["severity"], 5), -x["count"]))

    # ---- findings 消费（M1.5 收口：风险页唯一数据源）----
    def list_findings(self, task_id: str, severity: str = None, detector: str = None,
                      status: str = None, keyword: str = None, page: int = 1, size: int = 20) -> dict:
        """分页列出 findings，支持严重度/检测器/状态/关键词过滤；meta 已解析为 dict。"""
        where, params = ["task_id=?"], [task_id]
        if severity:
            where.append("severity=?"); params.append(severity)
        if detector:
            where.append("detector=?"); params.append(detector)
        if status:
            where.append("status=?"); params.append(status)
        if keyword:
            where.append("(title LIKE ? OR evidence LIKE ? OR entity LIKE ? OR detector LIKE ?)")
            kw = f"%{keyword}%"
            params += [kw, kw, kw, kw]
        w = " AND ".join(where)
        total = self.conn.execute(
            f"SELECT COUNT(*) c FROM findings WHERE {w}", params).fetchone()["c"]
        rows = self.conn.execute(
            f"SELECT * FROM findings WHERE {w} ORDER BY "
            f"CASE severity WHEN '严重' THEN 0 WHEN '高危' THEN 1 WHEN '中危' THEN 2 "
            f"WHEN '低危' THEN 3 ELSE 4 END, id DESC LIMIT ? OFFSET ?",
            params + [size, (page - 1) * size]).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["meta"] = json.loads(d["meta"] or "{}")
            except Exception:
                d["meta"] = {}
            out.append(d)
        return {"total": total, "rows": out}

    def findings_overview(self, task_id: str) -> list:
        """风险概览：按检测器聚合未处理（status='new'）finding 的数量与最高严重度。"""
        agg = {}
        for r in self.conn.execute(
            "SELECT detector, severity FROM findings WHERE task_id=? AND status='new'", (task_id,)):
            it = agg.setdefault(r["detector"], {"detector": r["detector"], "count": 0, "severity": "信息"})
            it["count"] += 1
            if self._SEV_ORDER.get(r["severity"], 5) < self._SEV_ORDER.get(it["severity"], 5):
                it["severity"] = r["severity"]
        return sorted(agg.values(), key=lambda x: -x["count"])

    def set_finding_status(self, finding_id, status: str) -> bool:
        """风险页治理回写：status ∈ new | confirmed | false_positive | whitelisted。"""
        self.conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
        self.conn.commit()
        return True

    def export_text(self, task_id: str) -> str:
        cur = self.conn.execute(
            "SELECT * FROM http_sessions WHERE task_id=? ORDER BY id", (task_id,)
        )
        lines = []
        for r in cur.fetchall():
            s = dict(r)
            req_h = json.loads(s["req_headers"] or "{}")
            resp_h = json.loads(s["resp_headers"] or "{}")
            lines.append(f"--- 会话 {s['pair_id']} ({s['request_time']}) ---")
            lines.append(f"{s['method'] or '-'} {s['url'] or '-'} {s['http_version'] or ''}")
            for k, v in req_h.items():
                lines.append(f"{k}: {v}")
            if s["req_body_text"]:
                lines.append("")
                lines.append(s["req_body_text"])
            lines.append("")
            lines.append(f"HTTP {s['status_code'] or '-'} {s['response_phrase'] or ''}")
            for k, v in resp_h.items():
                lines.append(f"{k}: {v}")
            if s["resp_body_text"]:
                lines.append("")
                lines.append(s["resp_body_text"])
            lines.append("")
        return "\n".join(lines)

    # ---- 仪表盘聚合 ----
    _SEV_ORDER = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息": 4}

    def task_overview(self) -> list:
        """跨任务对比：每个任务的 威胁/警告/正常 会话数（威胁=含严重/高危命中，警告=仅中低危命中）。"""
        tasks = self.list_tasks()
        if not tasks:
            return []
        threat: dict = {}
        warn: dict = {}
        for r in self.conn.execute(
            "SELECT task_id, dangers FROM http_sessions WHERE danger_count>0 AND dangers IS NOT NULL"
        ):
            tid = r["task_id"]
            try:
                sevset = {d.get("severity", "中危") for d in json.loads(r["dangers"])}
            except Exception:
                sevset = {"中危"}
            if sevset & {"严重", "高危"}:
                threat[tid] = threat.get(tid, 0) + 1
            else:
                warn[tid] = warn.get(tid, 0) + 1
        out = []
        for t in tasks:
            tid = t["id"]
            total = self.conn.execute(
                "SELECT COUNT(*) c FROM http_sessions WHERE task_id=?", (tid,)).fetchone()["c"]
            th, wa = threat.get(tid, 0), warn.get(tid, 0)
            out.append({"task_id": tid, "name": t["name"], "total": total,
                        "threat": th, "warn": wa, "normal": max(0, total - th - wa)})
        return out

    _PRIVATE_RE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1|localhost)", re.I)

    def threat_profile(self, task_id: str, top: int = 8) -> dict:
        """威胁画像：时间 × 方向（入站/出站/横向）双线序列 + 分 IP 迷你序列。
        方向判定：client_ip + Host 头里的服务器 IP，按私网段分 内/外。"""
        rows = self.conn.execute(
            "SELECT client_ip, ip_location, request_time, danger_count, dangers, req_headers, url "
            "FROM http_sessions WHERE task_id=? AND request_time IS NOT NULL ORDER BY request_time", (task_id,)).fetchall()
        if not rows:
            return {"empty": True}

        def host_of(r):
            h = ""
            try:
                h = (json.loads(r["req_headers"] or "{}").get("Host") or "").strip()
            except Exception:
                pass
            if not h:
                m = re.match(r"https?://([^/:]+)", r["url"] or "")
                h = m.group(1) if m else ""
            return h.split(":")[0].strip().lower().strip("[]")

        def private(ip):
            return bool(ip) and bool(self._PRIVATE_RE.match(ip))

        # 粒度自适应：分钟 → 小时 → 天
        minutes = {r["request_time"][:16] for r in rows}
        if len(minutes) <= 90:
            gran, klen, suffix = "minute", 16, ""
        elif len({r["request_time"][:13] for r in rows}) <= 90:
            gran, klen, suffix = "hour", 13, ":00"
        else:
            gran, klen, suffix = "day", 10, ""

        buckets: list = []
        bidx: dict = {}

        def b_of(t):
            k = t[:klen] + suffix
            if k not in bidx:
                bidx[k] = len(buckets)
                buckets.append(k)
            return bidx[k]

        def sev_max(j):
            best = ""
            try:
                for d in json.loads(j or "[]"):
                    s = d.get("severity", "中危")
                    if self._SEV_ORDER.get(s, 5) < self._SEV_ORDER.get(best, 9):
                        best = s
            except Exception:
                pass
            return best

        glob = {"in": [], "out": [], "lat": []}
        gth = {"in": [], "out": [], "lat": []}
        gsev: dict = {}
        ips: dict = {}

        def ensure(n):
            while len(glob["in"]) <= n:
                for a in list(glob.values()) + list(gth.values()):
                    a.append(0)

        for r in rows:
            c = r["client_ip"] or ""
            if not c:
                continue
            h = host_of(r)
            if not h:
                d = "unknown"
            elif private(c) and private(h):
                d = "lat"
            elif private(c):
                d = "out"
            elif private(h):
                d = "in"
            else:
                d = "ext"
            bi = b_of(r["request_time"])
            ensure(bi)
            dc = r["danger_count"] or 0
            it = ips.setdefault(c, {
                "ip": c, "loc": r["ip_location"] or "-",
                "total": 0, "threat": 0,
                "in": [], "out": [], "lat": [],
                "thin": [], "thout": [], "thlat": [],
                "host": {},
            })
            ensure_ip = False
            if len(it["in"]) <= bi:
                ensure_ip = True
            if ensure_ip:
                for a in ("in", "out", "lat", "thin", "thout", "thlat"):
                    while len(it[a]) <= bi:
                        it[a].append(0)
            it["total"] += 1
            if h and d != "unknown":
                it["host"][h] = it["host"].get(h, 0) + 1
            if d in ("in", "out", "lat"):
                it[d][bi] += 1
                glob[d][bi] += 1
                if dc > 0:
                    sv = sev_max(r["dangers"])
                    it["threat"] += dc
                    it["th" + d][bi] += 1
                    gth[d][bi] += 1
                    if sv:
                        for dd in ("in", "out", "lat"):
                            key = (bi, dd)
                            if self._SEV_ORDER.get(sv, 5) < self._SEV_ORDER.get(gsev.get(key, ""), 9):
                                gsev[key] = sv
            elif dc > 0:
                it["threat"] += dc

        n = len(buckets)
        threats = []
        for bi in range(n):
            c = gth["in"][bi] + gth["out"][bi] + gth["lat"][bi]
            if c:
                d = max(("in", "out", "lat"), key=lambda k: gth[k][bi])
                threats.append({"i": bi, "count": c, "dir": d,
                                "sev": gsev.get((bi, "in")) or gsev.get((bi, "out")) or gsev.get((bi, "lat")) or "中危"})
        burst = max(threats, key=lambda x: x["count"])["i"] if threats else -1

        ip_list = sorted(ips.values(), key=lambda x: (-x["threat"], -x["total"]))[:top]
        for it in ip_list:
            pts = []
            for bi in range(n):
                c = (it["thin"][bi] if bi < len(it["thin"]) else 0) + \
                    (it["thout"][bi] if bi < len(it["thout"]) else 0) + \
                    (it["thlat"][bi] if bi < len(it["thlat"]) else 0)
                if c:
                    d = max(("in", "out", "lat"), key=lambda k: (it["th" + k][bi] if bi < len(it["th" + k]) else 0))
                    pts.append({"i": bi, "count": c, "dir": d,
                                "sev": gsev.get((bi, "in")) or gsev.get((bi, "out")) or gsev.get((bi, "lat")) or "中危"})
            it["threats"] = pts
            it["burst"] = max(pts, key=lambda x: x["count"])["i"] if pts else -1
            it["host"] = sorted(it["host"].items(), key=lambda kv: -kv[1])[:3]

        return {
            "granularity": gran, "buckets": buckets,
            "series": {k: v[:n] for k, v in glob.items()},
            "threats": threats, "burst": burst,
            "ips": ip_list, "ip_count": len(ips),
        }

    def dashboard(self, task_id: str) -> dict:
        """仪表盘全部聚合一次算齐：总数 / 严重度 / Top规则 / Top URI / Top客户端 / 状态码 / 方法 / 时间线。"""
        base = "FROM http_sessions WHERE task_id=?"
        row = self.conn.execute(
            f"SELECT COUNT(*) c, COALESCE(SUM(danger_count>0),0) ds, COALESCE(SUM(danger_count),0) dh {base}",
            (task_id,)).fetchone()
        total, danger_sessions, danger_hits = row["c"] or 0, row["ds"] or 0, row["dh"] or 0

        sev: dict = {}
        for r in self.conn.execute(f"SELECT dangers {base} AND dangers IS NOT NULL", (task_id,)):
            for d in json.loads(r["dangers"]):
                k = d.get("severity", "中危")
                sev[k] = sev.get(k, 0) + 1
        severity = [{"severity": k, "count": v}
                    for k, v in sorted(sev.items(), key=lambda x: self._SEV_ORDER.get(x[0], 5))]

        top_rules = self.risk_overview(task_id)[:8]

        top_uris = [
            {"uri": r["uri"] or "-", "count": r["c"], "danger": r["d"] or 0}
            for r in self.conn.execute(
                f"SELECT uri, COUNT(*) c, COALESCE(SUM(danger_count),0) d {base} "
                "AND uri IS NOT NULL AND uri != '' GROUP BY uri ORDER BY c DESC LIMIT 8", (task_id,))
        ]

        top_ips = [
            {"ip": r["client_ip"], "loc": r["loc"] or "-", "count": r["c"], "danger": r["d"] or 0}
            for r in self.conn.execute(
                f"SELECT client_ip, MAX(ip_location) loc, COUNT(*) c, COALESCE(SUM(danger_count),0) d {base} "
                "AND client_ip IS NOT NULL AND client_ip != '' GROUP BY client_ip ORDER BY c DESC LIMIT 8", (task_id,))
        ]

        status = [
            {"bucket": r["k"], "count": r["c"]}
            for r in self.conn.execute(
                f"SELECT CASE WHEN status_code BETWEEN 200 AND 299 THEN '2xx' "
                "WHEN status_code BETWEEN 300 AND 399 THEN '3xx' "
                "WHEN status_code BETWEEN 400 AND 499 THEN '4xx' "
                "WHEN status_code BETWEEN 500 AND 599 THEN '5xx' "
                "WHEN status_code IS NULL THEN '无响应' ELSE '其他' END k, COUNT(*) c "
                f"{base} GROUP BY k ORDER BY k", (task_id,))
        ]

        methods = [
            {"method": r["k"] or "-", "count": r["c"]}
            for r in self.conn.execute(
                f"SELECT method k, COUNT(*) c {base} GROUP BY method ORDER BY c DESC LIMIT 6", (task_id,))
        ]

        # 时间线：先按分钟聚合，超过 60 桶自动升级为小时
        minutes = [
            {"bucket": r["m"], "count": r["c"]}
            for r in self.conn.execute(
                f"SELECT substr(request_time,1,16) m, COUNT(*) c {base} "
                "AND request_time IS NOT NULL GROUP BY m ORDER BY m", (task_id,))
        ]
        if len(minutes) > 60:
            agg: dict = {}
            for it in minutes:
                agg[it["bucket"][:13]] = agg.get(it["bucket"][:13], 0) + it["count"]
            minutes = [{"bucket": k, "count": v} for k, v in sorted(agg.items())]

        # 每会话威胁序列（仪表盘主图：X=会话，Y=威胁占比）
        sess_rows = self.conn.execute(
            f"SELECT id, pair_id, uri, method, client_ip, danger_count, dangers {base} "
            "ORDER BY id LIMIT 500", (task_id,)).fetchall()
        max_hits = max([r["danger_count"] or 0 for r in sess_rows] + [1])
        risk_items = []
        for r in sess_rows:
            hits = r["danger_count"] or 0
            level = "正常"
            if hits:
                try:
                    sevset = {d.get("severity", "中危") for d in json.loads(r["dangers"] or "[]")}
                except Exception:
                    sevset = {"中危"}
                level = "威胁" if sevset & {"严重", "高危"} else "警告"
            risk_items.append({
                "id": r["id"], "pair": r["pair_id"], "method": r["method"] or "-",
                "uri": (r["uri"] or "-")[:80], "ip": r["client_ip"] or "-",
                "hits": hits, "level": level,
            })
        session_risk = {
            "items": risk_items,
            "max_hits": max_hits,
            "shown": len(risk_items),
            "truncated": total > len(risk_items),
        }

        return {
            "total_sessions": total,
            "danger_sessions": danger_sessions,
            "danger_hits": danger_hits,
            "danger_rate": round(danger_sessions * 100.0 / total, 1) if total else 0.0,
            "severity": severity,
            "top_rules": top_rules,
            "top_uris": top_uris,
            "top_ips": top_ips,
            "status": status,
            "methods": methods,
            "timeline": minutes,
            "session_risk": session_risk,
        }
