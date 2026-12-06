# -*- coding: utf-8 -*-
"""协议插件：HTTP（tshark 字段解析 + keep-alive 配对状态机）。

配对策略平移自 TrafficWeb parse_pipeline（实测结论保留）：
- 响应到达时 FIFO 优先取最老未应答请求段（顺序 keep-alive 与管道化均正确）
- request_in 兜底：pending 为空时按帧号映射找段
- 切段判据 = method 非空；100-continue 等二次响应合并进同一响应
- 已知限制：服务端乱序响应（罕见）FIFO 错配；HTTP/2 多路复用按 tcp.stream 归并
"""
import csv
import io
from collections import deque
from datetime import datetime

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))
from traffic_engine.enrich import decode_body, IpLocator  # noqa: E402

# 与 tshark.py 的 TSHARK_FIELDS 索引严格一致
IDX = {
    "stream": 0, "method": 1, "uri": 2, "req_version": 3, "req_line": 4,
    "resp_version": 5, "resp_code": 6, "resp_phrase": 7, "resp_line": 8,
    "file_data": 9, "ip_src": 10, "full_uri": 11, "x_forwarded_for": 12,
    "frame_time": 13, "request_in": 14, "response_in": 15, "frame_no": 16,
}

# HTTP/1.x 走 http.* 字段；HTTP/2 走 http2.* 字段（h2 由 http2 插件单独配对）
DISPLAY_FILTER = "http || http2"


def parse_csv_line(line: str) -> list:
    csv.field_size_limit(1000 * 1024 * 1024)
    reader = csv.reader(io.StringIO(line), delimiter="|", quotechar='"')
    return next(reader)


def parse_headers(header_string: str) -> dict:
    """把 tshark 的头部整串拆成 {字段: 值}。

    注意库里存的是**字面量** `\r\n`（反斜杠 + r），不是真换行，
    之前按真换行替换，结果永远只有一个键，下游"头部数量"类判断全错。
    """
    headers = {}
    if not header_string:
        return headers
    text = (header_string
            .replace("\\r\\n", "\n")      # 字面量 \r\n
            .replace("\\n", "\n")          # 字面量 \n
            .replace("\r\n", "\n"))        # 真换行
    for line in text.split("\n"):
        line = line.strip().lstrip(",").strip()
        if line and ":" in line:
            key, value = line.split(":", 1)
            key = key.strip()
            if key:
                headers[key] = (headers[key] + ", " + value.strip()) if key in headers else value.strip()
    return headers


def parse_frame_time(raw: str):
    """tshark frame.time -> datetime（失败返回 None；纳秒位截断到 6 位再解析）。"""
    if not raw or raw == "Unknown":
        return None
    try:
        from dateutil.parser import parse
        cleaned = raw.replace("CST", "").strip()
        if "." in cleaned:
            head, _, frac = cleaned.partition(".")
            frac = "".join(ch for ch in frac if ch.isdigit())[:6]
            cleaned = f"{head}.{frac}" if frac else head
        return parse(cleaned)
    except Exception:
        return None


def to_record(fields: list, ip_locator: IpLocator = None) -> dict:
    """tshark 字段列表 -> 协议无关的记录 dict（供配对状态机使用）。"""
    def g(key):
        i = IDX[key]
        v = fields[i] if len(fields) > i else None
        return v or None

    method = g("method")
    http_type = "Request" if method else "Response"
    headers = parse_headers(g("req_line") if http_type == "Request" else g("resp_line"))

    ip = None
    if http_type == "Request":
        ip = (g("x_forwarded_for") or "").split(",")[0].strip() or g("ip_src")
    loc = ""
    if ip and ip_locator:
        loc = ip_locator.search(ip)

    frame_no = g("frame_no")
    return {
        "http_type": http_type,
        "stream_id": g("stream"),
        "method": method,
        "uri": g("uri"),
        "url": g("full_uri"),
        "ip": ip,
        "ip_location": loc,
        "headers": headers,
        "file_data": g("file_data") or "",
        "http_version": g("req_version") if http_type == "Request" else g("resp_version"),
        "response_code": g("resp_code"),
        "response_phrase": g("resp_phrase"),
        "request_time": parse_frame_time(g("frame_time")),
        "request_in": int(g("request_in")) if (g("request_in") or "").isdigit() else None,
        "response_in": int(g("response_in")) if (g("response_in") or "").isdigit() else None,
        "frame_no": int(frame_no) if (frame_no or "").isdigit() else None,
    }


class HttpPairing:
    """keep-alive 配对状态机。feed() 返回「已配对完成」的会话段列表。"""

    def __init__(self):
        self.streams = {}

    def _new_state(self):
        return {
            "seq": 0,
            "segments": {},    # seq -> segment
            "order": [],
            "pending": deque(),
            "frame_map": {},   # 请求帧号 -> seq
        }

    @staticmethod
    def _new_segment(stream_id: str, seq: int) -> dict:
        return {"stream_id": stream_id, "pair_id": f"{stream_id}:{seq}",
                "request": None, "response": None, "request_frame": None}

    @staticmethod
    def _merge(target: dict, part: dict):
        """续帧/二次响应合并：body 累加，空字段补填。"""
        for key in ("file_data",):
            target[key] = (target.get(key) or "") + (part.get(key) or "")
        for key in ("url", "uri", "request_time", "request_in", "response_in",
                    "response_code", "http_version", "ip", "ip_location",
                    "method", "response_phrase"):
            if not target.get(key) and part.get(key):
                target[key] = part[key]
        headers = target.get("headers") or {}
        for k, v in (part.get("headers") or {}).items():
            headers.setdefault(k, v)
        target["headers"] = headers

    def feed(self, rec: dict) -> list:
        stream_id = rec["stream_id"] or "0"
        ss = self.streams.setdefault(stream_id, self._new_state())
        done = []

        if rec["http_type"] == "Request":
            if rec["method"]:
                ss["seq"] += 1
                seq = ss["seq"]
                seg = self._new_segment(stream_id, seq)
                seg["request"] = rec
                seg["request_frame"] = rec["frame_no"]
                ss["segments"][seq] = seg
                ss["order"].append(seq)
                if rec["frame_no"]:
                    ss["frame_map"][rec["frame_no"]] = seq
                ss["pending"].append(seq)
            else:
                if ss["order"]:
                    last = ss["segments"][ss["order"][-1]]
                    if last["request"]:
                        self._merge(last["request"], rec)
        else:
            seq = None
            pair = rec["request_in"] or rec["response_in"]
            if ss["pending"]:
                seq = ss["pending"].popleft()
            elif pair and pair in ss["frame_map"]:
                seq = ss["frame_map"][pair]
            if seq is None:
                if ss["order"] and ss["segments"][ss["order"][-1]]["response"] is None:
                    seq = ss["order"][-1]
                else:
                    ss["seq"] += 1
                    seq = ss["seq"]
                    ss["segments"][seq] = self._new_segment(stream_id, seq)
                    ss["order"].append(seq)
            seg = ss["segments"][seq]
            if seg["response"] is None:
                seg["response"] = rec
                done.append(seg)          # ★ 响应到位即完成
                # 完成即出队（对应 TrafficWeb 的 _flush_complete 语义，
                # 否则 EOF flush 会把已写库的段再写一遍）
                del ss["segments"][seq]
                if seg.get("request_frame"):
                    ss["frame_map"].pop(seg["request_frame"], None)
                ss["order"] = [x for x in ss["order"] if x in ss["segments"]]
                if not ss["segments"]:
                    del self.streams[stream_id]
            else:
                self._merge(seg["response"], rec)
        return done

    def flush_all(self) -> list:
        """EOF：返回剩余全部段（含孤儿请求/响应）。"""
        rest = []
        for ss in self.streams.values():
            rest.extend(ss["segments"].values())
        self.streams.clear()
        return rest


def summarize_segment(seg: dict) -> dict:
    """把配对段压平为可存储/可展示的单行结构。"""
    MAX_BODY_HEX = 2 * 1024 * 1024   # 1MB body（2 hex 字符/字节），防 DB 膨胀
    req, resp = seg.get("request"), seg.get("response")
    base = req or resp or {}
    req_hex = (req or {}).get("file_data", "")
    resp_hex = (resp or {}).get("file_data", "")
    req_text, req_bin, req_size = decode_body(req_hex)
    resp_text, resp_bin, resp_size = decode_body(resp_hex)
    return {
        "stream_id": seg.get("stream_id"),
        "pair_id": seg.get("pair_id"),
        "url": base.get("url") or "",
        "uri": (req or {}).get("uri"),
        "method": (req or {}).get("method"),
        "client_ip": (req or {}).get("ip"),
        "ip_location": (req or {}).get("ip_location") or "",
        "status_code": (resp or {}).get("response_code"),
        "response_phrase": (resp or {}).get("response_phrase"),
        "http_version": (req or resp or {}).get("http_version"),
        "request_time": (req or {}).get("request_time"),
        "request_in": (req or {}).get("request_in"),
        "response_in": (resp or {}).get("response_in"),
        "req_headers": (req or {}).get("headers") or {},
        "resp_headers": (resp or {}).get("headers") or {},
        "req_body_size": req_size,
        "req_body_text": req_text,
        "req_body_binary": req_bin,
        # 二进制请求体保留原始 hex（截断到上限），供安全扫描与前端预览
        "req_body_hex": req_hex[:MAX_BODY_HEX] if (req_bin and req_hex) else None,
        "resp_body_size": resp_size,
        "resp_body_text": resp_text,
        "resp_body_binary": resp_bin,
        "completed": bool(req and resp),
    }
