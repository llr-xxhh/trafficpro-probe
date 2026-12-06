# -*- coding: utf-8 -*-
"""存储层：适配器接口 + 工厂。"""
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = PROJECT_ROOT / "data" / "trafficpro.db"

# 进程内单例缓存：按 db_path 缓存 SqliteStorage，避免每次请求新建连接
# （新建连接既慢又扩大写锁竞争窗口）。livecap 后台线程与 Flask 主线程共享同一实例，
# 依赖 SQLite 自身锁 + WAL + busy_timeout 串行化写操作。
_storage_cache: dict = {}
_storage_lock = threading.Lock()


def get_storage(engine: str = "sqlite", **kwargs):
    if engine == "sqlite":
        from .sqlite_store import SqliteStorage
        db_path = str(kwargs.get("db_path") or DEFAULT_DB)
        with _storage_lock:
            if db_path not in _storage_cache:
                _storage_cache[db_path] = SqliteStorage(db_path)
            return _storage_cache[db_path]
    if engine == "mysql":
        raise NotImplementedError("MySQL 适配器为预留扩展点（storage/mysql_store.py）")
    raise ValueError(f"未知存储引擎: {engine}")
