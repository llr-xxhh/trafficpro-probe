# -*- coding: utf-8 -*-
"""TrafficPro-R 检测框架：统一检测器接口、Finding 产出模型、Stage 调度。

设计文档：docs/检测框架设计.md
规划依据：《进阶规划》第四章（分析管线 + 五类特征 + 五大检测机制）
"""
from .base import BaseDetector, Finding
from .pipeline import StageRunner, STAGE_NAMES, default_registry
from .registry import Registry, get_registry, load_config, BUILTIN

__all__ = ["BaseDetector", "Finding", "StageRunner", "STAGE_NAMES",
           "default_registry", "Registry", "get_registry", "load_config", "BUILTIN"]
