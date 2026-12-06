# -*- coding: utf-8 -*-
"""检测器基类与统一产出模型。"""
import hashlib
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict


@dataclass
class Finding:
    """统一产出模型：所有检测器的结果都落到 findings 表。

    - score: 启发式打分 0-100；非打分检测器填 None（入库为 NULL）
    - entity_type/entity: 主实体，便于按 IP/域名/哈希聚合
    - session_id: 关联会话；纯行为类 finding（如 beaconing 周期）可为空
    - evidence: 证据原文（截断），人可读
    - meta: 结构化细节（命中的条件列表、周期值、基线偏离度…）
    """
    detector: str
    kind: str                  # payload | behavior | protocol | header | context
    severity: str              # 严重 | 高危 | 中危 | 低危 | 信息
    title: str
    entity_type: str = "ip"    # ip | domain | session | hash
    entity: str = ""
    session_id: str = ""
    score: int | None = None
    evidence: str = ""
    meta: dict = field(default_factory=dict)
    task_id: str = ""
    # ---- 治理字段（第一版就带，见《检测框架设计》§2）----
    status: str = "new"        # new | confirmed | false_positive | whitelisted
    dedup_key: str = ""        # (detector, entity, title) 哈希；重跑幂等 + 聚合键
    detector_version: int = 1  # 产出时的检测器版本；重跑触发依据（§4）

    def compute_dedup_key(self) -> str:
        """(detector, entity, title) 的稳定哈希；未显式指定时自动计算。"""
        if self.dedup_key:
            return self.dedup_key
        raw = f"{self.detector}\u0001{self.entity}\u0001{self.title}".encode("utf-8")
        return hashlib.md5(raw).hexdigest()[:16]

    def to_row(self):
        return (
            self.task_id, self.detector, self.kind, self.severity,
            self.score, self.entity_type, self.entity, self.session_id,
            self.title[:200], (self.evidence or "")[:500],
            json.dumps(self.meta, ensure_ascii=False),
            self.status, self.compute_dedup_key(), self.detector_version,
        )


SEVERITY_ORDER = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息": 4}


class BaseDetector(ABC):
    """所有检测器的基类。

    子类实现 detect()：读取 ctx 提供的任务数据，返回 Finding 列表。
    框架负责计时、落库、状态记录、异常隔离——子类只管判定逻辑。
    """

    id: str = "detector"       # 框架内唯一（库里/配置里/URL 参数都用它，别改）
    label: str = ""            # 中文显示名；为空则回落到 id
    stage: int = 4             # 所属 Stage（1 清洗 2 统计 3 分类 4 检测）
    kinds: tuple = ()          # 覆盖的特征类别（payload/behavior/protocol/header/context）
    enabled: bool = True

    # ---- 灵活化：可进阶 ----
    # level: 算法档位（1 粗糙 → 2 进阶 → 3 精细）。子类实现 detect_levelN()，
    #        detect() 按 self.level 分派；切换档位只改配置，不改接口。
    # version: 版本号。算法逻辑变化时 +1，框架据此识别旧任务需重跑。
    level: int = 1
    version: int = 1
    max_level: int = 3

    def available(self, ctx) -> bool:
        """依赖是否满足（如信誉库文件存在）。默认 True。"""
        return True

    def detect(self, task_id: str, ctx) -> list:
        """执行检测，返回 Finding 列表。禁止在此直接写库。

        默认按 self.level 分派到 detect_level1/2/3；子类也可直接覆写 detect()。
        """
        fn = getattr(self, f"detect_level{self.level}", None)
        if fn is None:
            raise NotImplementedError(f"{self.id} 未实现 level {self.level}")
        return fn(task_id, ctx)

    # ---- 各档算法占位（子类覆写）----
    def detect_level1(self, task_id, ctx) -> list:
        return []

    def detect_level2(self, task_id, ctx) -> list:
        return []

    def detect_level3(self, task_id, ctx) -> list:
        return []

    # ---- 参数与依赖（框架统一提供，检测器不写死阈值）----
    requires: tuple = ()       # 依赖的会话字段，缺了框架会跳过并记日志

    def p(self, key: str, default=None):
        """读 detectors.yaml 里本检测器的 params[key]，没配就用默认值。"""
        from . import settings
        return settings.params(self.id).get(key, default)

    @staticmethod
    def severity_from_score(score: int) -> str:
        """评分型检测器的统一映射，避免各写一套。"""
        if score >= 85:
            return "严重"
        if score >= 70:
            return "高危"
        if score >= 50:
            return "中危"
        if score >= 30:
            return "低危"
        return "信息"

    # ---- 便捷方法 ----
    def make(self, **kw) -> Finding:
        kw.setdefault("detector", self.id)
        kw.setdefault("detector_version", self.version)
        return Finding(**kw)

    @staticmethod
    def now():
        return time.strftime("%Y-%m-%d %H:%M:%S")


class DetectContext:
    """检测上下文：惰性数据访问 + 配置。避免检测器各自开库。

    storage: SqliteStorage 实例（app 与引擎共用）
    config : dict，检测器自定义配置（黑名单路径、阈值等）

    内存策略：sessions()/flows() 只加载"轻字段"（检测器判定所需的元数据），
    不捞 req_body_text/resp_body_text/req_body_hex 等大字段——否则大 pcap
    （数十万会话）会把正文全堆进内存。正文按需用 body() 单独查单条。
    """

    # 检测器判定所需的轻字段（不含正文/hex 大字段）。新增检测器若需其他字段，
    # 优先在此扩展，避免回退到 SELECT *。
    _SESSION_LIGHT = (
        "id,stream_id,pair_id,url,uri,method,client_ip,ip_location,"
        "status_code,response_phrase,http_version,request_time,request_in,response_in,"
        "req_headers,resp_headers,req_body_size,resp_body_size,completed,danger_count,dangers"
    )
    _FLOW_LIGHT = ("id,src_ip,dst_ip,src_port,dst_port,forward_bytes,"
                   "reverse_bytes,app_protocol,http_sessions,tls_fingerprints,dns_messages")

    def __init__(self, storage, config: dict | None = None):
        self.storage = storage
        self.config = config or {}
        self._cache = {}

    def sessions(self, task_id):
        """任务全部会话的轻字段（缓存一次加载）。不含正文大字段。

        需要看正文/hex 时用 body(task_id, session_id) 单条取。
        """
        key = ("sessions", task_id)
        if key not in self._cache:
            cur = self.storage.conn.execute(
                f"SELECT {self._SESSION_LIGHT} FROM http_sessions WHERE task_id=?",
                (task_id,))
            self._cache[key] = [dict(r) for r in cur.fetchall()]
        return self._cache[key]

    def body(self, task_id, session_id):
        """按需加载单条会话的正文/hex（大字段，不缓存）。"""
        cur = self.storage.conn.execute(
            "SELECT req_body_text, resp_body_text, req_body_hex "
            "FROM http_sessions WHERE task_id=? AND id=?",
            (task_id, session_id))
        row = cur.fetchone()
        return dict(row) if row else {}

    def flows(self, task_id):
        key = ("flows", task_id)
        if key not in self._cache:
            cur = self.storage.conn.execute(
                f"SELECT {self._FLOW_LIGHT} FROM flows WHERE task_id=?", (task_id,))
            self._cache[key] = [dict(r) for r in cur.fetchall()]
        return self._cache[key]
