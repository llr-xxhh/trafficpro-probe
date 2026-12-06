# -*- coding: utf-8 -*-
"""检测器注册表：框架的"可加可减、可进阶"总开关。

装配流程：BUILTIN（内置清单）→ detectors.yaml（覆盖 enabled / level / params）
          → Registry（实例化 + 过滤 + 排序）→ StageRunner 消费。

配置与元信息分三处：
- detectors.yaml     启停、档位、数值参数（可被页面写入）
- data/lists/*.txt   可枚举词条（工具 UA、敏感路径…）
- data/rules/*.yaml  行为规则（一种行为一条）
"""
from __future__ import annotations

import importlib
from pathlib import Path

import yaml

from .base import BaseDetector

CONFIG_PATH = Path(__file__).resolve().parents[2] / "detectors.yaml"


def _instantiate(cls_path: str):
    """\"reputation:ReputationDetector\" → 实例。"""
    mod_name, _, cls_name = cls_path.partition(":")
    m = importlib.import_module(f".detectors.{mod_name}", package=__package__)
    return getattr(m, cls_name)()


# 内置检测器清单。加一个检测器 = 加一行。
BUILTIN = {
    "signature":      {"module": "signature",      "cls": "SignatureAdapter"},
    "reputation":     {"module": "reputation",     "cls": "ReputationDetector"},
    "behavior":       {"module": "behavior",       "cls": "BehaviorDetector"},
    "protocol_anom":  {"module": "protocol_anom",  "cls": "ProtocolAnomalyDetector"},
    "heuristic":      {"module": "heuristic",      "cls": "HeuristicDetector"},
    "correlation":    {"module": "correlation",    "cls": "CorrelationDetector"},
}

LABELS = {
    "signature": "规则命中检测器",
    "reputation": "情报比对检测器",
    "behavior": "行为统计检测器",
    "protocol_anom": "协议异常检测器",
    "heuristic": "启发式评分检测器",
    "correlation": "关联分析检测器",
}

DESCS = {
    "signature": "用上千条正则扫 URI、请求头、请求体，命中已知攻击特征（SQL 注入、路径穿越、"
                 "命令注入、XSS、扫描器 UA 等）。靠特征库，快而准，但换个写法可能绕过。",
    "protocol_anom": "不看内容看形态：请求头过少、UA 超长、头部含控制字符、非常规 HTTP 方法。"
                     "抓的是脚本和工具留下的粗糙痕迹。",
    "behavior": "把每种行为写成一条规则（条件全中才报），内置五条：周期心跳、定长轮询、"
                "高频盲试、低速探测、定长上报。规则可在下方增删改，条件从 16 个特征里选："
                "次数、间隔、间隔波动、最常见间隔占比、响应/请求体长度及波动、目标数与路径"
                "多样性、404 占比、窗口峰值、UA 种类等。命中时证据会列出每条条件的实际值。",
    "heuristic": "多个弱信号加权求和（无 UA、工具 UA、敏感路径、特殊符号、4xx 等），"
                 "达到阈值才报。目的是把「单看都不算证据」的线索叠成判断。",
    "reputation": "拿来源 IP 与 Host 域名比对离线黑名单（精确 IP / CIDR 段 / 域名），命中即报。"
                  "清单就是卡片里的两个框（对应 data/intel/ips.txt、domains.txt），改完保存即时生效。",
    "correlation": "把同一来源 IP 的多类命中串成一条「攻击链」事件（如 扫描→注入→回连），"
                   "风险页不再是一堆零散告警。只读其他检测器的产出，所以最后才跑；"
                   "判定条件写在 data/rules/correlation.yaml，规则表和另外三类一样可增删改。",
}

STAGE_NAME = {3: "分类", 4: "检测"}

PARAM_DEFAULTS = {
    "behavior": {"window_sec": 60, "max_per_rule": 20},
    "protocol_anom": {"max_findings": 30},
    "heuristic": {"threshold": 60, "max_findings": 30},
    "reputation": {},
    "signature": {},
    "correlation": {},
}

PARAM_LABELS = {
    "behavior": {
        "window_sec": "统计窗口（秒）",
        "max_per_rule": "每条规则最多产出",
    },
    "protocol_anom": {
        "max_findings": "最多产出条数",
    },
    "heuristic": {
        "threshold": "告警阈值（分）",
        "max_findings": "最多产出条数",
    },
}

PARAM_DOCS = {
    "behavior": {
        "window_sec": "算「窗口内峰值请求数」用的窗口长度，默认 60 秒",
        "max_per_rule": "同一条规则最多报多少个实体，防刷屏，默认 20",
    },
    "protocol_anom": {
        "max_findings": "单个检测器最多产出多少条（防刷屏）",
    },
    "heuristic": {
        "threshold": "累加分数达到它才告警（越低调越敏感）",
        "max_findings": "单个检测器最多产出多少条",
    },
}

DETECTOR_LISTS = {
    "heuristic": ["tool_ua", "sensitive_paths", "dynamic_ext"],
    "protocol_anom": ["allowed_methods"],
    "reputation": ["intel_ips", "intel_domains"],
}


def catalog(config: dict | None = None) -> list[dict]:
    """全部内置检测器 + 启用状态（含被停用的，前端要用它画按钮）。"""
    cfg = config if config is not None else load_config()
    out = []
    for det_id in BUILTIN:
        o = cfg.get(det_id) or {}
        out.append({
            "id": det_id,
            "label": LABELS.get(det_id, det_id),
            "enabled": o.get("enabled", True) is not False,
            "level": int(o.get("level", 1)),
            "stage": 3 if det_id in ("behavior", "protocol_anom") else 4,
            "params": dict(o.get("params") or {}),
            "defaults": PARAM_DEFAULTS.get(det_id, {}),
            "desc": DESCS.get(det_id, ""),
            "param_labels": PARAM_LABELS.get(det_id, {}),
            "param_docs": PARAM_DOCS.get(det_id, {}),
            "lists": DETECTOR_LISTS.get(det_id, []),
        })
    return out


def load_config(path: Path | None = None) -> dict:
    """读 detectors.yaml，返回 {detector_id: {enabled, level, params}}。"""
    p = path or CONFIG_PATH
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data.get("detectors", {}) or {}


class Registry:
    """检测器注册表：实例化 + 配置覆盖 + 过滤 + 排序。"""

    def __init__(self, config: dict | None = None, builtin: dict | None = None):
        self._config = config if config is not None else load_config()
        self._builtin = builtin or BUILTIN
        self.detectors: list[BaseDetector] = []
        self._by_id: dict[str, BaseDetector] = {}
        self._assemble()

    def _assemble(self):
        for det_id, meta in self._builtin.items():
            override = self._config.get(det_id) or {}
            if override.get("enabled") is False:
                continue
            try:
                det = _instantiate(f"{meta['module']}:{meta['cls']}")
            except Exception as e:
                print(f"[registry] 加载检测器 {det_id} 失败: {e}")
                continue
            det.id = det_id
            if "level" in override:
                det.level = int(override["level"])
            if "switch" in override:
                det.variant = override["switch"]
            self.detectors.append(det)
            self._by_id[det_id] = det
        self.detectors.sort(key=lambda d: (d.stage, bool(getattr(d, "depends_on", ()))))

    # ---- 查询 ----
    def all(self) -> list[BaseDetector]:
        return list(self.detectors)

    def add(self, detector: BaseDetector):
        if detector.id in self._by_id:
            raise ValueError(f"检测器 {detector.id} 已存在")
        self.detectors.append(detector)
        self._by_id[detector.id] = detector
        self.detectors.sort(key=lambda d: (d.stage, bool(getattr(d, "depends_on", ()))))
        return detector

    def remove(self, det_id: str) -> bool:
        if det_id not in self._by_id:
            return False
        self.detectors = [d for d in self.detectors if d.id != det_id]
        del self._by_id[det_id]
        return True

    def get(self, det_id: str) -> BaseDetector | None:
        return self._by_id.get(det_id)

    def by_stage(self, stage: int) -> list[BaseDetector]:
        return [d for d in self.detectors if d.stage == stage]

    def ids(self) -> list[str]:
        return [d.id for d in self.detectors]

    def summary(self) -> list[dict]:
        return [
            {"id": d.id, "stage": d.stage, "level": d.level,
             "version": d.version, "kinds": list(d.kinds),
             "label": d.label or d.id}
            for d in self.detectors
        ]


_singleton: Registry | None = None


def get_registry(config: dict | None = None) -> Registry:
    global _singleton
    if config is not None:
        _singleton = Registry(config)
        return _singleton
    if _singleton is None:
        _singleton = Registry()
    return _singleton
