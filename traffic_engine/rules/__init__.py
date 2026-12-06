# -*- coding: utf-8 -*-
"""规则库子模块。

- store.py   RuleStore：基线规则（config_baseline.yaml，只读）+ `.rule` 展开 + SQLite 自定义规则
- extract.py 二进制文件提取（61 条签名，来自 baseline yaml）

扫描器不在这里：检测由 Rust 扩展 `trafficpro.scan_sqlite()` 负责，
Python 侧只保留规则数据的读写与校验。
"""
from .store import RuleStore

__all__ = ["RuleStore"]
