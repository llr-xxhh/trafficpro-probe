# -*- coding: utf-8 -*-
"""HTTP/2 会话配对（明文或已解密的 h2）。

与 HTTP/1.x 的差别：
- 没有请求行/状态行，方法/路径/状态都在伪头部（:method / :path / :status）
- 一次 TCP 连接上多个并发流，按 (tcp.stream, http2.streamid) 配对
- 头部在 HEADERS 帧里（tshark 已做 HPACK 解码，给出 header.name/value 列表）
- 正文在 DATA 帧里（http2.data.data 是十六进制）

这里只做"把帧拼成会话"，落地仍复用 HTTP/1.x 的 summarize_segment 结构。
"""
from __future__ import annotations

from datetime import datetime


def _split_multi(v: str) -> list[str]:
    """tshark 多值字段是逗号分隔（值里含逗号时会被引号包住，这里只处理常见情况）。"""
    return [x for x in (v or "").split(",") if x != ""]


def _pick_stream_id(streamids: str) -> int:
    """一个包可能同时含 SETTINGS(0) 和 HEADERS(1)，取最大的非零流号。"""
    ids = [int(x) for x in _split_multi(streamids) if x.isdigit()]
    nz = [i for i in ids if i > 0]
    return max(nz) if nz else 0


def _ts(epoch: str) -> str:
    try:
        return datetime.fromtimestamp(float(epoch)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except (TypeError, ValueError):
        return ""


class H2Pairing:
    """按 (tcp.stream, streamid) 攒一对请求/响应。"""

    def __init__(self):
        self.flows: dict[tuple, dict] = {}

    def feed(self, *, frame: str, tcp_stream: str, streamids: str,
             names: str, values: str, data_hex: str, src_ip: str,
             dst_ip: str, epoch: str):
        sid = _pick_stream_id(streamids)
        if not sid:
            return
        key = (tcp_stream, sid)
        flow = self.flows.setdefault(key, {
            "req": None, "resp": None, "req_hex": [], "resp_hex": [],
            "client_ip": "", "server_ip": "", "request_time": "", "request_in": "",
            "response_in": "", "stream": tcp_stream, "sid": sid,
        })

        name_list = _split_multi(names)
        value_list = _split_multi(values)
        headers = {}
        for i, n in enumerate(name_list):
            v = value_list[i] if i < len(value_list) else ""
            headers[n] = v

        if ":method" in headers or ":path" in headers:
            if not flow["req"]:
                flow["client_ip"] = src_ip
                flow["server_ip"] = dst_ip
                flow["request_time"] = _ts(epoch)
                flow["request_in"] = frame
            flow["req"] = headers
        elif ":status" in headers:
            flow["resp"] = headers
            flow["response_in"] = frame

        if data_hex:
            if flow["resp"] is not None:
                flow["resp_hex"].append(data_hex)
            else:
                flow["req_hex"].append(data_hex)

    def flush(self) -> list[dict]:
        """把攒好的流转成 summarize_segment 能吃的结构。"""
        out = []
        for (tcp_stream, sid), f in self.flows.items():
            req_h = f["req"] or {}
            resp_h = f["resp"] or {}
            if not req_h and not resp_h:
                continue
            authority = req_h.get(":authority") or req_h.get("host") or f["server_ip"]
            path = req_h.get(":path") or "/"
            scheme = req_h.get(":scheme") or "https"
            req = {
                "method": req_h.get(":method"),
                "uri": path,
                "url": f"{scheme}://{authority}{path}",
                "http_version": "2",
                "headers": {k: v for k, v in req_h.items() if not k.startswith(":")},
                "ip": f["client_ip"],
                "request_time": f["request_time"],
                "request_in": f["request_in"],
                "file_data": "".join(f["req_hex"]),
            }
            resp = {
                "response_code": resp_h.get(":status"),
                "response_phrase": "",
                "http_version": "2",
                "headers": {k: v for k, v in resp_h.items() if not k.startswith(":")},
                "response_in": f["response_in"],
                "file_data": "".join(f["resp_hex"]),
            }
            out.append({
                "stream_id": tcp_stream,
                "pair_id": f"{tcp_stream}:{sid}",
                "request": req if req_h else None,
                "response": resp if resp_h else None,
            })
        return out
