# -*- coding: utf-8 -*-
"""会话头部的统一解析入口。

库里 `req_headers` / `resp_headers` 是 JSON 文本，但历史上存法不一致：
新解析是 {字段: 值}，早期是 {"Host": "值\\r\\n,字段: 值\\r\\n..."} 的单键整串。
这里统一兜住两种格式，键一律小写，避免各检测器各写一套 json.loads。
"""
import json


def session_headers(raw) -> dict:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(obj, dict) or not obj:
        return {}
    if len(obj) > 1:
        return {str(k).lower(): str(v) for k, v in obj.items()}
    # 旧格式：只有一个键，值里带着完整的其余头部
    key, val = next(iter(obj.items()))
    from ..protocols.http import parse_headers
    parsed = parse_headers(f"{key}: {val}")
    return {k.lower(): v for k, v in parsed.items()}
