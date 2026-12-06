# -*- coding: utf-8 -*-
"""规则库：基线规则（config_baseline.yaml，只读保留原样）+ 自定义规则（SQLite rules 表）。

语义对齐 TrafficWeb rules_service：
- source = baseline / custom；基线只读不可改删，自定义可 CRUD
- get_merged_rules() 合并输出 SecurityScanner 的 JSON_rules 格式
  {'safety_testing': {rule_id: {name, detection_location, rules, severity}}}
- 基线规则 enabled 可关闭（关闭状态记在 rules 表，不改 YAML 原文件）
"""
import json
import re
import sqlite3
from pathlib import Path

import yaml

RULES_TABLE = """
CREATE TABLE IF NOT EXISTS rules (
    rule_id     TEXT PRIMARY KEY,
    name        TEXT,
    detection_location TEXT,
    rules       TEXT,
    severity    TEXT,
    enabled     INTEGER DEFAULT 1,
    source      TEXT DEFAULT 'custom',
    deleted     INTEGER DEFAULT 0
);
"""


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


class RuleStore:
    """规则库管理。conn: 与业务库同一个 sqlite3.Connection（单文件库，规则表就在里面）。"""

    def __init__(self, conn: sqlite3.Connection, baseline_path: str = None):
        self.conn = conn
        conn.executescript(RULES_TABLE)
        try:
            conn.execute("ALTER TABLE rules ADD COLUMN deleted INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass  # 字段已存在
        try:
            conn.execute("ALTER TABLE rules ADD COLUMN origin TEXT DEFAULT ''")
        except sqlite3.OperationalError:
            pass  # 字段已存在
        try:
            conn.execute("ALTER TABLE rules ADD COLUMN num INTEGER")
        except sqlite3.OperationalError:
            pass  # 字段已存在
        conn.commit()
        self.baseline_path = baseline_path or str(
            Path(__file__).resolve().parents[2] / "config_baseline.yaml")
        self._seed_baseline()
        self._migrate_rule_files()
        self._backfill_origin()
        self._backfill_num()

    # ---- .rule 文件展开（语义对齐原版 examine.py：lib/<file> 逐行一条规则，跳过空行/注释） ----
    def _expand_rule_files(self, rules) -> list:
        lib = Path(__file__).resolve().parents[2] / "lib"
        out = []
        for r in rules:
            if isinstance(r, str) and r.endswith(".rule"):
                p = lib / r
                if p.exists():
                    out += [line.strip() for line in p.read_text(encoding="utf-8", errors="replace").splitlines()
                            if line.strip() and not line.startswith("#")]
                else:
                    print(f"警告: 规则文件 {r} 未找到")
            else:
                out.append(r)
        return out

    def _migrate_rule_files(self):
        """旧库中已种子化的基线规则若还引用 .rule 文件，一次性展开为具体模式。"""
        for row in self.conn.execute("SELECT rule_id, rules FROM rules WHERE source='baseline'").fetchall():
            rules = json.loads(row["rules"] or "[]")
            if any(isinstance(r, str) and r.endswith(".rule") for r in rules):
                origin = ",".join(r for r in rules if isinstance(r, str) and r.endswith(".rule"))
                expanded = self._expand_rule_files(rules)
                if expanded != rules:
                    self.conn.execute("UPDATE rules SET rules=?, origin=? WHERE rule_id=?",
                                      (json.dumps(expanded, ensure_ascii=False), origin, row["rule_id"]))
        self.conn.commit()

    def _backfill_origin(self):
        """存量库补 origin：按基线 YAML 里的 .rule 引用回填（对已展开的旧库生效）。"""
        for rule_id, data in self._load_baseline().items():
            refs = [r for r in _as_list(data.get("rules")) if isinstance(r, str) and r.endswith(".rule")]
            if not refs:
                continue
            origin = ",".join(refs)
            self.conn.execute("UPDATE rules SET origin=? WHERE rule_id=? AND (origin IS NULL OR origin='')",
                              (origin, rule_id))
        self.conn.commit()

    def _backfill_num(self):
        """给所有规则补数字编号 num（对外统一用数字展示与操作，内部仍用 rule_id 定位）。"""
        rows = self.conn.execute(
            "SELECT rule_id FROM rules WHERE num IS NULL"
            " ORDER BY CASE source WHEN 'baseline' THEN 0 ELSE 1 END, rule_id").fetchall()
        nxt = self.conn.execute("SELECT COALESCE(MAX(num),0) FROM rules").fetchone()[0]
        for row in rows:
            nxt += 1
            self.conn.execute("UPDATE rules SET num=? WHERE rule_id=?", (nxt, row["rule_id"]))
        self.conn.commit()

    def _resolve(self, key):
        """定位兼容：数字编号（num）或原 rule_id 均可。"""
        if isinstance(key, int) or (isinstance(key, str) and str(key).isdigit()):
            row = self.conn.execute("SELECT rule_id FROM rules WHERE num=?", (int(key),)).fetchone()
            if row:
                return row["rule_id"]
        return key

    # ---- 基线种子（首次灌入，之后以库里 enabled 状态为准；YAML 原文件永不改写） ----
    def _load_baseline(self) -> dict:
        with open(self.baseline_path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return (data or {}).get("safety_testing") or {}

    def _seed_baseline(self):
        have = {r[0] for r in self.conn.execute("SELECT rule_id FROM rules")}
        for rule_id, data in self._load_baseline().items():
            if rule_id in have:
                continue
            self.conn.execute(
                "INSERT OR IGNORE INTO rules (rule_id,name,detection_location,rules,severity,enabled,source,origin)"
                " VALUES (?,?,?,?,?,1,'baseline',?)",
                (rule_id,
                 json.dumps(_as_list(data.get("name")), ensure_ascii=False),
                 json.dumps(_as_list(data.get("detection_location")) or ["ALL"], ensure_ascii=False),
                 json.dumps(self._expand_rule_files(_as_list(data.get("rules"))), ensure_ascii=False),
                 json.dumps(_as_list(data.get("severity")) or ["中危"], ensure_ascii=False),
                 ",".join(r for r in _as_list(data.get("rules")) if isinstance(r, str) and r.endswith(".rule"))),
            )
        self.conn.commit()

    def _row_to_dict(self, r) -> dict:
        return {
            "rule_id": r["rule_id"],
            "name": json.loads(r["name"] or "[]"),
            "detection_location": json.loads(r["detection_location"] or '["ALL"]'),
            "rules": json.loads(r["rules"] or "[]"),
            "severity": json.loads(r["severity"] or '["中危"]'),
            "enabled": bool(r["enabled"]),
            "source": r["source"],
            "origin": (r["origin"] if "origin" in r.keys() else "") or "",
            "num": r["num"] if "num" in r.keys() else None,
        }

    # ---- 查询 ----
    def list_rules(self) -> list:
        rows = self.conn.execute("SELECT * FROM rules WHERE deleted=0 ORDER BY num").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_rule(self, rule_id: str):
        r = self.conn.execute("SELECT * FROM rules WHERE rule_id=?", (self._resolve(rule_id),)).fetchone()
        return self._row_to_dict(r) if r else None

    def get_merged_rules(self) -> dict:
        """合并全部启用规则 → SecurityScanner JSON_rules 格式。"""
        merged = {}
        for r in self.conn.execute("SELECT * FROM rules WHERE deleted=0 AND enabled=1 ORDER BY rule_id"):
            d = self._row_to_dict(r)
            merged[d["rule_id"]] = {
                "name": d["name"],
                "detection_location": d["detection_location"],
                "rules": d["rules"],
                "severity": d["severity"],
            }
        return {"safety_testing": merged}

    # ---- 自定义规则 CRUD ----
    def create_rule(self, data: dict) -> dict:
        name = _as_list(data.get("name")) or ["新规则"]
        location = _as_list(data.get("detection_location")) or ["ALL"]
        rules = _as_list(data.get("rules"))
        severity = _as_list(data.get("severity")) or ["中危"]
        for pattern in rules:
            re.compile(pattern)
        n = self.conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
        rule_id = f"rule_{n + 1}"
        while self.conn.execute("SELECT 1 FROM rules WHERE rule_id=?", (rule_id,)).fetchone():
            n += 1
            rule_id = f"rule_{n + 1}"
        num = self.conn.execute("SELECT COALESCE(MAX(num),0) FROM rules").fetchone()[0] + 1
        self.conn.execute(
            "INSERT INTO rules (rule_id,name,detection_location,rules,severity,enabled,source,num)"
            " VALUES (?,?,?,?,?,1,'custom',?)",
            (rule_id, json.dumps(name, ensure_ascii=False),
             json.dumps(location, ensure_ascii=False),
             json.dumps(rules, ensure_ascii=False),
             json.dumps(severity, ensure_ascii=False), num),
        )
        self.conn.commit()
        return self.get_rule(rule_id)

    def update_rule(self, rule_id: str, data: dict) -> dict:
        rule_id = self._resolve(rule_id)
        row = self.get_rule(rule_id)
        if not row:
            raise ValueError(f"规则不存在: {rule_id}")
        for key in ("name", "detection_location", "rules", "severity"):
            if key in data:
                val = _as_list(data[key]) if not isinstance(data[key], list) else data[key]
                row[key] = val
        if "enabled" in data:
            row["enabled"] = bool(data["enabled"])
        for pattern in row["rules"]:
            re.compile(pattern)
        self.conn.execute(
            "UPDATE rules SET name=?,detection_location=?,rules=?,severity=?,enabled=? WHERE rule_id=?",
            (json.dumps(row["name"], ensure_ascii=False),
             json.dumps(row["detection_location"], ensure_ascii=False),
             json.dumps(row["rules"], ensure_ascii=False),
             json.dumps(row["severity"], ensure_ascii=False),
             1 if row["enabled"] else 0, rule_id),
        )
        self.conn.commit()
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: str):
        """软删除：基线组不物理消失，重启后 _seed_baseline 因 id 已存在不会重新灌入。"""
        rule_id = self._resolve(rule_id)
        if not self.conn.execute("SELECT 1 FROM rules WHERE rule_id=? AND deleted=0", (rule_id,)).fetchone():
            raise ValueError(f"规则不存在: {rule_id}")
        self.conn.execute("UPDATE rules SET deleted=1, enabled=0 WHERE rule_id=?", (rule_id,))
        self.conn.commit()

    def toggle_enabled(self, rule_id: str, enabled: bool) -> dict:
        """基线规则也允许启停（原语义：不可改内容，但可关闭）。"""
        rule_id = self._resolve(rule_id)
        self.conn.execute("UPDATE rules SET enabled=? WHERE rule_id=?",
                          (1 if enabled else 0, rule_id))
        self.conn.commit()
        return self.get_rule(rule_id)

    # ---- 导入 / 导出 ----
    def export_merged(self) -> dict:
        return self.get_merged_rules()["safety_testing"]

    def upsert_rules(self, imported: dict) -> dict:
        stats = {"added": 0, "updated": 0, "skipped": 0}
        for rule_id, data in (imported or {}).items():
            if not isinstance(data, dict):
                stats["skipped"] += 1
                continue
            rules = _as_list(data.get("rules"))
            if not rules:
                stats["skipped"] += 1
                continue
            for pattern in rules:
                re.compile(pattern)
            name = json.dumps(_as_list(data.get("name")) or ["导入规则"], ensure_ascii=False)
            location = json.dumps(_as_list(data.get("detection_location")) or ["ALL"], ensure_ascii=False)
            severity = json.dumps(_as_list(data.get("severity")) or ["中危"], ensure_ascii=False)
            rules_json = json.dumps(rules, ensure_ascii=False)
            if self.conn.execute("SELECT 1 FROM rules WHERE rule_id=?", (rule_id,)).fetchone():
                self.conn.execute(
                    "UPDATE rules SET name=?,detection_location=?,rules=?,severity=?,enabled=1 WHERE rule_id=?",
                    (name, location, rules_json, severity, rule_id))
                stats["updated"] += 1
            else:
                self.conn.execute(
                    "INSERT INTO rules (rule_id,name,detection_location,rules,severity,enabled,source)"
                    " VALUES (?,?,?,?,?,1,'custom')", (rule_id, name, location, rules_json, severity))
                stats["added"] += 1
        self.conn.commit()
        return stats

    def validate_all(self) -> dict:
        bad = []
        for rule_id, data in self.export_merged().items():
            for i, pattern in enumerate(data.get("rules", [])):
                try:
                    re.compile(pattern)
                except re.error as e:
                    bad.append({"rule_id": rule_id, "index": i, "rule": pattern, "error": str(e)})
        return {"total": len(self.export_merged()), "bad": bad}
