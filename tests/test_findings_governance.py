# -*- coding: utf-8 -*-
"""离线回归测试：检测框架治理字段 + schema 迁移 + 重跑保护 + version 触发器。

覆盖（对应《检测框架设计》§2/§4/§5 的稳定契约）：
1. ensure_schema 新库建全列 + PRAGMA user_version
2. 旧库（缺治理字段）迁移补列 + 迁移幂等
3. Finding.to_row 输出 14 列 + dedup_key 稳定哈希
4. make() 自动注入 detector_version
5. _replace_findings 只删 status='new'，保护人工结论
6. stale_detectors 识别版本落后的检测器
7. 端到端：SignatureAdapter 跑 run_stage 落库含治理字段 + 幂等重跑
"""
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traffic_engine.detect.schema import ensure_schema, SCHEMA_VERSION
from traffic_engine.detect.base import Finding, BaseDetector
from traffic_engine.detect.pipeline import StageRunner
from traffic_engine.detect.detectors.signature import SignatureAdapter
from traffic_engine.storage.sqlite_store import SqliteStorage

FAILED = []


def check(name, cond, extra=""):
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f"  {extra}" if extra else ""))
    if not cond:
        FAILED.append(name)


# ---- 1. 新库建表全列 + user_version ----
conn = sqlite3.connect(":memory:")
conn.row_factory = sqlite3.Row
ensure_schema(conn)
cols = [r[1] for r in conn.execute("PRAGMA table_info(findings)")]
for c in ("status", "dedup_key", "detector_version", "created_at"):
    check(f"新库 findings 含列 {c}", c in cols)
check("user_version=SCHEMA_VERSION", conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION)

# ---- 2. 旧库（13 列）迁移补列 + 幂等 ----
old = sqlite3.connect(":memory:")
old.row_factory = sqlite3.Row
old.execute("""CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, detector TEXT, kind TEXT,
    severity TEXT, score INTEGER, entity_type TEXT, entity TEXT, session_id TEXT,
    title TEXT, evidence TEXT, meta TEXT, created_at TEXT)""")
old.execute("CREATE TABLE stage_runs (id INTEGER PRIMARY KEY AUTOINCREMENT)")
old.execute("PRAGMA user_version = 0")
old.commit()
ensure_schema(old)
cols2 = [r[1] for r in old.execute("PRAGMA table_info(findings)")]
for c in ("status", "dedup_key", "detector_version"):
    check(f"旧库迁移补列 {c}", c in cols2)
ensure_schema(old)  # 重复执行应无异常
check("迁移幂等（重复执行无异常）", True)

# ---- 3. Finding.to_row + dedup_key 稳定性 ----
f = Finding(detector="sig", kind="payload", severity="中危", title="T", entity="1.2.3.4")
check("to_row 输出 14 元组", len(f.to_row()) == 14, f"got {len(f.to_row())}")
k = f.compute_dedup_key()
check("dedup_key 16 位稳定", len(k) == 16 and k == f.compute_dedup_key())
f2 = Finding(detector="sig", kind="payload", severity="中危", title="T", entity="1.2.3.4")
f3 = Finding(detector="sig", kind="payload", severity="中危", title="T", entity="5.6.7.8")
check("同 detector+entity+title 同键", k == f2.compute_dedup_key())
check("不同 entity 不同键", k != f3.compute_dedup_key())

# ---- 4. make() 注入 detector_version ----
class D7(BaseDetector):
    id = "d7"
    stage = 4
    version = 7

check("make 注入 detector_version=7", D7().make(kind="x", severity="中危", title="t").detector_version == 7)

# ---- 5. _replace_findings 只删 status='new' ----
class FakeStorage:
    def __init__(self, c):
        self.conn = c

conn3 = sqlite3.connect(":memory:")
conn3.row_factory = sqlite3.Row
ensure_schema(conn3)
sr = StageRunner(FakeStorage(conn3), detectors=[])
for st, kk in (("new", "k1"), ("confirmed", "k2"), ("false_positive", "k3")):
    conn3.execute(
        "INSERT INTO findings (task_id,detector,kind,severity,title,entity,status,dedup_key,detector_version) "
        "VALUES ('t1','d','payload','中危','x','1',?,?,1)", (st, kk))
conn3.commit()
sr._replace_findings("t1", "d", [Finding(detector="d", kind="payload", severity="中危",
                                          title="newA", entity="1", dedup_key="k9")])
remain = [r["status"] for r in conn3.execute(
    "SELECT status FROM findings WHERE task_id='t1' AND detector='d'")]
check("重跑后人工结论保留", set(remain) == {"new", "confirmed", "false_positive"}, str(remain))
check("new 仅 1 条", sum(1 for x in remain if x == "new") == 1)

# ---- 6. stale_detectors 识别版本落后 ----
class D8(BaseDetector):
    id = "d8"
    stage = 4
    version = 8

conn4 = sqlite3.connect(":memory:")
conn4.row_factory = sqlite3.Row
ensure_schema(conn4)
sr4 = StageRunner(FakeStorage(conn4), detectors=[D7(), D8()])
conn4.execute("INSERT INTO findings (task_id,detector,kind,severity,title,entity,status,dedup_key,detector_version) "
              "VALUES ('t1','d7','payload','中危','a','1','new','k',7)")
conn4.execute("INSERT INTO findings (task_id,detector,kind,severity,title,entity,status,dedup_key,detector_version) "
              "VALUES ('t1','d8','payload','中危','a','1','new','k',9)")
conn4.commit()
stale = sr4.stale_detectors("t1")
check("d7 版本一致不 stale", "d7" not in stale)
check("d8 版本落后被识别", stale.get("d8") == (9, 8), str(stale))

# ---- 7. 端到端：SignatureAdapter 从 dangers 读，跑 run_stage 落库 ----
tmp = tempfile.mkdtemp()
db = os.path.join(tmp, "test.db")
storage = SqliteStorage(db)
# 插入一条带规则命中的会话（dangers JSON），对齐 Rust 引擎落库结构
storage.write_session("t1", {
    "pair_id": "p-1001", "method": "GET", "uri": "/index.php?id=1",
    "url": "http://10.0.0.1/index.php?id=1", "client_ip": "10.0.0.5",
    "ip_location": "内网", "status_code": "200", "response_phrase": "OK",
    "request_time": "2026-09-24 10:00:00", "completed": True,
    "req_headers": {"Host": "10.0.0.1", "User-Agent": "sqlmap/1.0"}, "resp_headers": {},
    "dangers": [{"rule_type": "payload", "rule_name": "SQL注入", "matched": "id=1'", "severity": "高危"}],
})
storage.commit()
sr7 = StageRunner(storage, detectors=[SignatureAdapter()])
res = sr7.run_stage("t1", 4)
check("run_stage 返回 ok", res.get("signature", {}).get("status") == "ok", str(res))
row = storage.conn.execute(
    "SELECT detector,status,dedup_key,detector_version,session_id,entity FROM findings WHERE task_id='t1'").fetchone()
check("findings 落库含治理字段", row is not None and row["status"] == "new"
      and row["detector_version"] == SignatureAdapter().version and row["dedup_key"],
      dict(row) if row else None)
check("signature session_id=pair_id（可回看会话）", row["session_id"] == "p-1001", str(dict(row)))
check("signature entity=client_ip", row["entity"] == "10.0.0.5")
sr7.run_stage("t1", 4)  # 幂等重跑
n = storage.conn.execute("SELECT COUNT(*) c FROM findings WHERE task_id='t1'").fetchone()["c"]
check("幂等重跑后总数不变", n == 1, f"count={n}")

print()
print("=" * 50)
if FAILED:
    print(f"失败 {len(FAILED)} 项: {FAILED}")
    sys.exit(1)
print("全部通过")
