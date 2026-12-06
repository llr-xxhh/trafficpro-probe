# -*- coding: utf-8 -*-
"""文件提取：从流/负载原始字节里按签名还原传输的文件（如上传的 RAR/图片）。

- binary_extraction.py 自 TrafficWeb 原样平移（61 条签名来自 config_baseline.yaml）
- 本模块提供字节级入口：extract_from_bytes(data) → [提取结果]
- 语义对齐原 extract.py：header+footer 精确提取，footer 不匹配时回退"header 起整段提取"
"""
import hashlib
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from binary_extraction import extract_file, load_signatures  # noqa: E402

BASELINE = Path(__file__).resolve().parents[2] / "config_baseline.yaml"


def load_sigs():
    return load_signatures(str(BASELINE))


def extract_from_bytes(data: bytes, output_dir: str, url: str = "") -> list:
    """在字节流中按签名找文件并落盘，返回提取结果列表（可命中多个）。"""
    if not data:
        return []
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    sigs = load_sigs()
    results = []
    seen_types = set()
    hex_str = data.hex()

    for sig in sigs:
        if not sig.get("enabled", True):
            continue
        header = sig["header"].lower()
        start = hex_str.find(header)
        if start < 0:
            continue
        # 从命中处截断后再走原提取逻辑（header+footer / 回退整段）
        seg = hex_str[start:]
        r = extract_file(seg, sigs, output_dir=output_dir, url=url or f"stream_{start}")
        if r.get("status") != "提取成功":
            # 回退：header 匹配但 footer 不匹配 → 按数据末尾整段提取
            try:
                raw = bytes.fromhex(seg)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                digest = hashlib.sha256(raw).hexdigest()[:16]
                fname = f"{ts}_{digest}_0.{sig['type']}"
                fpath = Path(output_dir) / fname
                fpath.write_bytes(raw)
                r = {"filename": fname, "filetype": sig["type"], "size": len(raw),
                     "url": url, "status": "提取成功", "save_path": str(fpath),
                     "signature": sig.get("type", "") + " (整段提取)"}
            except Exception:
                continue
        if r.get("filetype") in seen_types:
            continue
        seen_types.add(r.get("filetype"))
        results.append(r)
        if len(results) >= 5:   # 防炸：单流最多提取 5 个
            break
    return results
