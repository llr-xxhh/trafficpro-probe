# -*- coding: utf-8 -*-
"""检测框架 schema 管理：findings / stage_runs 的建表与版本化迁移。

稳定契约（为何单源 + 版本化）：
- 这两张表的结构只在本文件定义，其他任何地方不再写它们的 CREATE / ALTER，
  避免"改一处忘一处"（表结构双维护是历史债务来源）。
- 用 PRAGMA user_version 记录框架 schema 版本，每次改表结构 bump SCHEMA_VERSION
  并在 MIGRATIONS 里登记一段幂等迁移；旧库自动升级，新库直接建最新结构。
- 迁移必须幂等（可重复执行），因为 webapp 与 CLI 都可能在进程启动时触发。

版本历史：
  v0 → v1（2026-09-24）：findings 加入治理字段 status / dedup_key / detector_version，
        配合误报治理状态机与 version 重跑触发器。
"""
import sqlite3

SCHEMA_VERSION = 1

# ---- 最新版完整建表（新库直接建全量；旧库 IF NOT EXISTS 不动作）----
_DDL_TABLES = """
CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT,
    detector   TEXT,
    kind       TEXT,
    severity   TEXT,
    score      INTEGER,
    entity_type TEXT,
    entity     TEXT,
    session_id TEXT,
    title      TEXT,
    evidence   TEXT,
    meta       TEXT,
    status     TEXT DEFAULT 'new',
    dedup_key  TEXT,
    detector_version INTEGER DEFAULT 1,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS stage_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT,
    stage       INTEGER,
    detector_id TEXT,
    status      TEXT,          -- running | ok | error
    started_at  TEXT,
    finished_at TEXT,
    findings_count INTEGER DEFAULT 0,
    error       TEXT
);
"""

# ---- 索引（必须在列全部就位后执行）----
_DDL_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id);
CREATE INDEX IF NOT EXISTS idx_findings_det  ON findings(task_id, detector);
CREATE INDEX IF NOT EXISTS idx_findings_sev  ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_dedup ON findings(dedup_key);
"""

# ---- 增量迁移：{起始版本: [(列名, ALTER DDL), ...]}，逐版本幂等执行 ----
MIGRATIONS = {
    0: [  # v0（旧库，缺治理字段）→ v1
        ("status",           "ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'new'"),
        ("dedup_key",        "ALTER TABLE findings ADD COLUMN dedup_key TEXT"),
        ("detector_version", "ALTER TABLE findings ADD COLUMN detector_version INTEGER DEFAULT 1"),
    ],
}


def ensure_schema(conn: sqlite3.Connection) -> None:
    """幂等：建表 → 按 user_version 逐版本补列 → 建索引 → 写版本号。

    可重复调用；进程启动与检测执行前均可安全触发。
    """
    cur_ver = conn.execute("PRAGMA user_version").fetchone()[0]

    # 1) 建表（新库建全量结构；旧库的表已存在，IF NOT EXISTS 跳过）
    conn.executescript(_DDL_TABLES)

    # 2) 旧库增量补列
    if cur_ver < SCHEMA_VERSION:
        existing = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        for ver in range(cur_ver, SCHEMA_VERSION):
            for col, ddl in MIGRATIONS.get(ver, []):
                if col not in existing:
                    conn.execute(ddl)
                    existing.add(col)

    # 3) 建索引（此时所有列已就位，引用新列的索引不会失败）
    conn.executescript(_DDL_INDEXES)

    # 4) 记录版本号
    if cur_ver < SCHEMA_VERSION:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()
