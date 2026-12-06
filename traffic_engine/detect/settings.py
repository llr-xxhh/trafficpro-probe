# -*- coding: utf-8 -*-
"""检测器配置读写：detectors.yaml 的 enabled / level / params。

为什么手写文本补丁而不是 yaml.safe_dump：
配置文件里有大量注释说明，dump 一次注释全丢。这里只改目标那几行，其余原样保留。
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

CONFIG_PATH = Path(__file__).resolve().parents[2] / "detectors.yaml"


def _path(path: Path | None = None) -> Path:
    return path or CONFIG_PATH


def load(path: Path | None = None) -> dict:
    p = _path(path)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data.get("detectors", {}) or {}


def params(det_id: str, path: Path | None = None) -> dict:
    """某检测器的自定义参数（没有就是空 dict）。"""
    return (load(path).get(det_id) or {}).get("params") or {}


def is_enabled(det_id: str, path: Path | None = None) -> bool:
    return (load(path).get(det_id) or {}).get("enabled", True) is not False


def _block_bounds(lines: list[str], det_id: str):
    """返回该检测器块的行号范围 [start, end)，找不到返回 None。"""
    start = None
    pat = re.compile(rf"^  {re.escape(det_id)}\s*:\s*$")
    for i, line in enumerate(lines):
        if pat.match(line.rstrip("\n")):
            start = i
            break
    if start is None:
        return None
    end = len(lines)
    for j in range(start + 1, len(lines)):
        raw = lines[j]
        if raw.strip() and not raw.startswith("    "):
            end = j
            break
    return start, end


def set_enabled(det_id: str, enabled: bool, path: Path | None = None) -> bool:
    """只改该检测器块里的 enabled 行；块不存在就追加一个。"""
    p = _path(path)
    text = p.read_text(encoding="utf-8") if p.exists() else "detectors:\n"
    lines = text.splitlines(keepends=True)
    bounds = _block_bounds(lines, det_id)
    value = "true" if enabled else "false"

    if bounds:
        start, end = bounds
        for i in range(start + 1, end):
            if re.match(r"^    enabled\s*:", lines[i]):
                lines[i] = re.sub(r"(^    enabled\s*:\s*)\S+", rf"\g<1>{value}", lines[i])
                break
        else:
            lines.insert(start + 1, f"    enabled: {value}\n")
    else:
        if not text.endswith("\n"):
            lines.append("\n")
        lines.append(f"\n  {det_id}:\n    enabled: {value}\n")

    p.write_text("".join(lines), encoding="utf-8")
    return enabled


def _ensure_block(lines: list[str], det_id: str) -> tuple[int, int]:
    bounds = _block_bounds(lines, det_id)
    if bounds:
        return bounds
    lines.append(f"\n  {det_id}:\n")
    return len(lines) - 1, len(lines)


def set_level(det_id: str, level: int, path: Path | None = None) -> int:
    """改档位（1 粗糙 / 2 进阶 / 3 精细）。"""
    p = _path(path)
    text = p.read_text(encoding="utf-8") if p.exists() else "detectors://n"
    lines = text.splitlines(keepends=True)
    start, end = _ensure_block(lines, det_id)
    for i in range(start + 1, end):
        if re.match(r"^    level\s*:", lines[i]):
            lines[i] = re.sub(r"(^    level\s*:\s*)\d+", rf"\g<1>{int(level)}", lines[i])
            break
    else:
        lines.insert(start + 1, f"    level: {int(level)}\n")
    p.write_text("".join(lines), encoding="utf-8")
    return int(level)


def set_params(det_id: str, params: dict, path: Path | None = None) -> dict:
    """写 params。整块替换成一行行内 YAML，注释只丢 params 这行。"""
    p = _path(path)
    text = p.read_text(encoding="utf-8") if p.exists() else "detectors://n"
    lines = text.splitlines(keepends=True)
    start, end = _ensure_block(lines, det_id)

    # 删掉旧的 params 行及其缩进子行
    i = start + 1
    while i < end:
        if re.match(r"^    params\s*:", lines[i]):
            del lines[i]
            while i < len(lines) and lines[i].startswith("      "):
                del lines[i]
            end -= 1
            break
        i += 1

    inline = yaml.safe_dump(params, default_flow_style=True, allow_unicode=True).strip()
    lines.insert(start + 1, f"    params: {inline}\n")
    p.write_text("".join(lines), encoding="utf-8")
    return params
