# -*- coding: utf-8 -*-
"""Stage 调度器与检测器注册表。

- run_stage(task_id, stage): 跑某任务某 Stage 的全部检测器，状态写 stage_runs，
  findings 先删旧再插（幂等可重跑）。
- 现有 Rust 引擎 alerts 表 = signature 检测器的既有产物，本框架不重复执行签名扫描；
  signature 检测器只做"读 alerts 转 Finding"的适配（供合并展示）。
"""
import time
import traceback

from .base import BaseDetector, Finding
from .registry import Registry, get_registry
from .schema import ensure_schema

STAGE_NAMES = {1: "清洗", 2: "行为统计", 3: "特征分类", 4: "检测"}


class StageRunner:
    def __init__(self, storage, detectors: list | None = None, config: dict | None = None):
        """storage: SqliteStorage；detectors: 检测器实例列表，缺省从注册表装配。"""
        self.storage = storage
        self.config = config or {}
        self.conn = storage.conn
        ensure_schema(self.conn)   # 幂等建表 + 版本化迁移（单源在 schema.py）
        # 灵活化：缺省走注册表（读 detectors.yaml 覆盖 enabled/level），
        # 也可显式传 detectors 列表覆盖（测试/特殊场景）。
        if detectors is not None:
            self.detectors = detectors
        else:
            self.registry = get_registry(config or None)
            self.detectors = self.registry.all()

    # ---- 注册 ----
    def register(self, detector: BaseDetector):
        self.detectors.append(detector)

    def by_stage(self, stage: int):
        return [d for d in self.detectors
                if d.stage == stage and d.available(self._ctx_for(None))]

    # ---- 执行 ----
    def run_stage(self, task_id: str, stage: int) -> dict:
        """跑某 Stage 的全部检测器。返回 {detector_id: {status, findings}}。"""
        ctx = self._ctx_for(task_id)
        results = {}
        dets = [d for d in self.detectors if d.stage == stage]
        # 关联分析读的是其他检测器的产物，必须排在最后（稳定排序）
        dets.sort(key=lambda d: 1 if d.id == "correlation" else 0)
        for det in dets:
            need = getattr(det, "requires", ())
            if need:
                fields = set(ctx.sessions(task_id)[0]) if ctx.sessions(task_id) else set()
                missing = [f for f in need if f not in fields]
                if missing:
                    results[det.id] = {"status": "skipped", "findings": 0,
                                       "reason": f"缺字段 {missing}"}
                    continue
            run_id = self._run_start(task_id, stage, det.id)
            try:
                findings = det.detect(task_id, ctx) or []
                self._replace_findings(task_id, det.id, findings)
                self._run_finish(run_id, "ok", len(findings))
                results[det.id] = {"status": "ok", "findings": len(findings)}
            except Exception as e:
                traceback.print_exc()
                self._run_finish(run_id, "error", 0, str(e))
                results[det.id] = {"status": "error", "error": str(e)}
        return results

    def run_one(self, task_id: str, det_id: str) -> dict:
        """只跑一个检测器（管理中心里"试跑"用）。"""
        det = self._by_id.get(det_id) if hasattr(self, "_by_id") else None
        if det is None:
            for d in self.detectors:
                if d.id == det_id:
                    det = d
                    break
        if det is None:
            return {"status": "missing", "findings": 0}
        ctx = self._ctx_for(task_id)
        run_id = self._run_start(task_id, det.stage, det.id)
        try:
            findings = det.detect(task_id, ctx) or []
            self._replace_findings(task_id, det.id, findings)
            self._run_finish(run_id, "ok", len(findings))
            return {"status": "ok", "findings": len(findings)}
        except Exception as e:
            self._run_finish(run_id, "error", 0, str(e))
            return {"status": "error", "error": str(e)}

    def run_all_stages(self, task_id: str, stages=(3, 4)) -> dict:
        out = {}
        for s in stages:
            out.update(self.run_stage(task_id, s))
        return out

    run_all = run_all_stages   # 向后兼容别名

    # ---- version 重跑触发器（§4）：识别数据陈旧的检测器 ----
    def stale_detectors(self, task_id: str) -> dict:
        """返回 {detector_id: (stored_version, current_version)}，仅含版本落后的检测器。

        规则/算法升级（detector.version +1）后，用此方法找出"旧任务是旧版算法算的"，
        供自动重跑与前端"数据陈旧"提示使用。stored_version 取该检测器现存 findings 的
        最高版本（无 findings 则视为无需重跑，返回里不出现）。
        """
        stale = {}
        for det in self.detectors:
            row = self.conn.execute(
                "SELECT MAX(detector_version) FROM findings WHERE task_id=? AND detector=?",
                (task_id, det.id)).fetchone()[0]
            if row is not None and int(row) != int(det.version):
                stale[det.id] = (int(row), int(det.version))
        return stale

    # ---- 供检测器重跑时清理旧 finding ----
    def _replace_findings(self, task_id, detector_id, findings: list):
        # 只清理未处理的（status='new'），保留人工结论（confirmed/false_positive/whitelisted）
        self.conn.execute(
            "DELETE FROM findings WHERE task_id=? AND detector=? AND status='new'",
            (task_id, detector_id))
        rows = []
        for f in findings:
            f.task_id = f.task_id or task_id
            rows.append(f.to_row())
        if rows:
            self.conn.executemany(
                "INSERT INTO findings (task_id,detector,kind,severity,score,"
                "entity_type,entity,session_id,title,evidence,meta,status,dedup_key,"
                "detector_version,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now','localtime'))", rows)
        self.conn.commit()

    def _run_start(self, task_id, stage, detector_id) -> int:
        cur = self.conn.execute(
            "INSERT INTO stage_runs (task_id,stage,detector_id,status,started_at) "
            "VALUES (?,?,?,?,datetime('now','localtime'))",
            (task_id, stage, detector_id, "running"))
        self.conn.commit()
        return cur.lastrowid

    def _run_finish(self, run_id, status, count, error=None):
        self.conn.execute(
            "UPDATE stage_runs SET status=?, finished_at=datetime('now','localtime'), "
            "findings_count=?, error=? WHERE id=?",
            (status, count, error, run_id))
        self.conn.commit()

    def _ctx_for(self, task_id):
        from .base import DetectContext
        ctx = DetectContext(self.storage, self.config)
        if task_id:
            ctx.sessions(task_id)   # 预热
        return ctx


def default_registry(storage=None) -> list:
    """全部内置检测器（经注册表装配，受 detectors.yaml 的 enabled/level 控制）。

    参数 storage 保留兼容旧调用，实际不再使用——注册表不依赖 storage 实例化。
    """
    return get_registry().all()
