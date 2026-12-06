# -*- coding: utf-8 -*-
"""检测用的可编辑清单（词表）：让"加条件"不用改代码。

设计：条件分两类
- 数值阈值（阈值、窗口）→ detectors.yaml 的 params，管理中心填数字
- 可枚举词条（工具 UA、敏感路径、动态扩展名、允许的 method）→ data/lists/*.txt
  一行一条，# 开头注释，改完即时生效（按 mtime 缓存重载）

检测器只认「清单名」，清单内容交给这里和文件，所以新增词条 = 在页面里加一行。
"""
from __future__ import annotations

from pathlib import Path

LIST_DIR = Path(__file__).resolve().parents[2] / "data" / "lists"
INTEL_DIR = Path(__file__).resolve().parents[2] / "data" / "intel"

# 情报清单直接映射到 data/intel 下的文件，页面上改的就是检测器读的那份
PATHS = {
    "intel_ips": INTEL_DIR / "ips.txt",
    "intel_domains": INTEL_DIR / "domains.txt",
}

# 清单名 → (中文名, 说明, 默认词条)
DEFAULTS = {
    "tool_ua": (
        "工具类 UA 关键词",
        "UA 里出现这些关键词即视为脚本/扫描器",
        ["sqlmap", "nikto", "nmap", "masscan", "curl", "wget", "python",
         "go-http", "java/", "okhttp", "scanner", "zgrab"],
    ),
    "sensitive_paths": (
        "敏感路径关键词",
        "URI 命中即计分（后台、备份、配置、控制台）",
        ["/admin", "/backup", "/.git", "/phpmyadmin", "/wp-admin",
         "/wp-login", "/config", "/.env", "/manager", "/console"],
    ),
    "dynamic_ext": (
        "动态脚本扩展名",
        "POST 到这些后缀时计分",
        [".php", ".jsp", ".asp", ".aspx", ".cgi"],
    ),
    "allowed_methods": (
        "允许的 HTTP 方法",
        "不在这里的方法判为协议异常",
        ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"],
    ),
    "intel_ips": (
        "恶意 / 可疑 IP 清单",
        "精确 IP 或 CIDR 段，一行一条；情报比对检测器直接读这份",
        [],
    ),
    "intel_domains": (
        "恶意域名清单",
        "域名一行一条，匹配 Host 与 URL 域名；情报比对检测器直接读这份",
        [],
    ),
}

_cache: dict[str, tuple[float, list[str]]] = {}


def _path(name: str) -> Path:
    return PATHS.get(name) or (LIST_DIR / f"{name}.txt")


def ensure_files():
    """首次使用时把默认词表落盘，方便用户直接改。"""
    LIST_DIR.mkdir(parents=True, exist_ok=True)
    INTEL_DIR.mkdir(parents=True, exist_ok=True)
    for name, (title, doc, items) in DEFAULTS.items():
        p = _path(name)
        if not p.exists():
            p.write_text(
                f"# {title}\n# {doc}\n# 一行一条，# 开头为注释\n\n" + "\n".join(items) + "\n",
                encoding="utf-8",
            )


def get(name: str) -> list[str]:
    """读清单（按 mtime 缓存）；文件缺失回落到默认值。"""
    p = _path(name)
    if not p.exists():
        ensure_files()
    try:
        mtime = p.stat().st_mtime
    except OSError:
        return list(DEFAULTS.get(name, ("", "", []))[2])
    hit = _cache.get(name)
    if hit and hit[0] == mtime:
        return hit[1]
    items = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            items.append(line)
    _cache[name] = (mtime, items)
    return items


def set_lines(name: str, lines: list[str]) -> list[str]:
    """整表覆盖写回（保留标题注释），并让缓存失效。"""
    if name not in DEFAULTS:
        raise KeyError(name)
    title, doc, _ = DEFAULTS[name]
    clean = [str(x).strip() for x in lines if str(x).strip()]
    LIST_DIR.mkdir(parents=True, exist_ok=True)
    INTEL_DIR.mkdir(parents=True, exist_ok=True)
    _path(name).write_text(
        f"# {title}\n# {doc}\n# 一行一条，# 开头为注释\n\n" + "\n".join(clean) + "\n",
        encoding="utf-8",
    )
    _cache.pop(name, None)
    return clean


def info() -> list[dict]:
    """给前端：清单名、中文名、说明、当前词条数。"""
    out = []
    for name, (title, doc, _default) in DEFAULTS.items():
        out.append({"name": name, "title": title, "doc": doc, "count": len(get(name))})
    return out
