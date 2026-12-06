# -*- coding: utf-8 -*-
"""增强处理：body 解码 / 可打印判断 / IP 归属。"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def is_printable(hex_str: str) -> bool:
    """80% 以上可见字符视为文本。"""
    if not hex_str:
        return False
    try:
        data = bytes.fromhex(hex_str)
    except (ValueError, TypeError):
        return False
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data) >= 0.8


def decode_body(hex_str: str):
    """返回 (body_text, body_binary, body_size)。二进制时 text 为 None。"""
    if not hex_str:
        return None, False, 0
    size = len(hex_str) // 2
    if is_printable(hex_str):
        try:
            return bytes.fromhex(hex_str).decode("utf-8", errors="replace"), False, size
        except Exception:
            pass
    return None, True, size


class IpLocator:
    """lib/ip2region.xdb 离线归属地查询，加载失败时静默降级为空串。"""

    def __init__(self, xdb_path: str = None):
        self.xdb_path = xdb_path or str(PROJECT_ROOT / "lib" / "ip2region.xdb")
        self._searcher = None
        self._failed = False

    def _ensure(self):
        if self._searcher is not None or self._failed:
            return
        try:
            sys.path.insert(0, str(PROJECT_ROOT / "lib"))
            from XdbSearcher import XdbSearcher  # noqa
            cb = XdbSearcher.loadContentFromFile(self.xdb_path)
            self._searcher = XdbSearcher(contentBuff=cb)
        except Exception:
            self._failed = True

    def search(self, ip: str) -> str:
        if not ip:
            return ""
        self._ensure()
        if self._searcher is None:
            return ""
        try:
            return self._searcher.search(ip) or ""
        except Exception:
            return ""
