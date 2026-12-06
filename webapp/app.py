# -*- coding: utf-8 -*-
"""流量分析专项平台 Web（Flask 薄壳，能力全部来自 traffic_engine）。"""
import string
import sys
import os
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]          # TrafficPro/
sys.path.insert(0, str(ROOT))

from flask import Flask, request, jsonify, send_from_directory, send_file  # noqa: E402

import trafficpro                                   # noqa: E402
from traffic_engine.storage import get_storage      # noqa: E402
from traffic_engine.rules import RuleStore               # noqa: E402
from traffic_engine import packets as pkts          # noqa: E402
from traffic_engine.engine import analyze as tshark_analyze  # noqa: E402
from traffic_engine.rules.extract import extract_from_bytes  # noqa: E402
from traffic_engine.detect import StageRunner      # noqa: E402

DATA = ROOT / "data"
UPLOADS = DATA / "uploads"
DB = DATA / "trafficpro.db"
UPLOADS.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, static_folder="static", static_url_path="/static")
app._started_at = time.time()
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 ** 3    # 2GB

# 解析实时进度：pcap 绝对路径 -> 已解析行数（内存态，重启后自然清零）
PARSE_PROGRESS = {}


def _storage():
    return get_storage("sqlite", db_path=DB)


def _ensure_db():
    """首次运行就建好检测表：便携版是空库，不能等检测跑完才建表。"""
    try:
        from traffic_engine.detect.schema import ensure_schema
        st = _storage()
        ensure_schema(st.conn)
    except Exception as e:
        print("[schema]", e)


_ensure_db()


def _rule_store():
    return RuleStore(_storage().conn)


def _count_packets(pcap_path):
    """用 tshark 的 io,stat 统计总帧数（`-q -z io,stat,0` 只扫一遍，不解析协议树）。"""
    try:
        from traffic_engine.tshark import find_tshark
        p = subprocess.run(
            [find_tshark(), "-r", str(pcap_path), "-q", "-z", "io,stat,0"],
            capture_output=True, timeout=900,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        import re
        nums = re.findall(r"\|\s*[\d.]+ <> [\d.]+\s*\|\s*(\d+)\s*\|",
                          p.stdout.decode("utf-8", "replace"))
        return max(int(x) for x in nums) if nums else None
    except Exception:
        return None


def _parse_and_scan(pcap_path, task_id, name, progress_key=None, keylog=None):
    """tshark 解析落库，再交给 Rust 规则引擎扫描（检测只在 Rust 侧做）。"""
    st = _storage()
    progress = None
    if progress_key is not None:
        progress = lambda n: PARSE_PROGRESS.__setitem__(progress_key, n)
    # 大包走并行：按包数切段，多线程各跑一个 tshark，最后合并会话
    parts = int(os.environ.get("TRAFFICPRO_PARTS", "0") or 0)
    if keylog:
        parts = 1        # 解密场景不切段，避免段边界丢握手
    size = os.path.getsize(str(pcap_path)) if os.path.exists(str(pcap_path)) else 0
    if not parts and size >= int(os.environ.get("TRAFFICPRO_PARALLEL_MB", "256")) * 1048576:
        parts = min(8, os.cpu_count() or 4)

    if parts > 1:
        from traffic_engine.parallel import analyze_parallel
        st.begin_task(task_id, name, str(pcap_path))
        sessions, elapsed, pkts = analyze_parallel(
            str(pcap_path), st, task_id, parts=parts, workers=parts, progress=progress)
        st.finish_task(task_id, sessions, "done",
                       parse_seconds=elapsed, packet_count=pkts)
        tid = task_id
    else:
        tid, sessions, elapsed = tshark_analyze(
            str(pcap_path), st, protocol="http", progress=progress,
            task_id=task_id, name=name, sslkeylogfile=keylog or None,
        )
    base = str(ROOT)
    if not (parts > 1):
        trafficpro.scan_sqlite(
            str(DB), tid,
            baseline_rules_path=f"{base}/config_baseline.yaml",
            rules_lib_dir=f"{base}/lib",
            rules_db_path=str(DB),
        )
    return tid, sessions, elapsed, _count_packets(pcap_path)


def _log(msg):
    """检测/解析的错误写文件，别只 print 到看不见的 stdout。"""
    try:
        with open(DATA / "web.log", "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except Exception:
        pass


def _sync_session_risk(task_id):
    """把检测器产出回写到会话的 dangers，让列表里的「风险」列与风险页一致。

    只回写非 signature 的 findings（signature 本身就是从 dangers 转出来的，避免自我复制）。
    回写项带 src=findings 标记，重跑时先清旧项再写，保证幂等。
    """
    import json as _json
    st = _storage()
    rows = st.conn.execute(
        "SELECT id, session_id, detector, severity, title, evidence FROM findings "
        "WHERE task_id=? AND session_id<>'' AND detector<>'signature'", (task_id,)
    ).fetchall()
    by_session = {}
    for r in rows:
        by_session.setdefault(str(r["session_id"]), []).append(r)
    touched = 0
    for pair_id, items in by_session.items():
        cur = st.conn.execute(
            "SELECT dangers FROM http_sessions WHERE task_id=? AND pair_id=?",
            (task_id, pair_id)).fetchone()
        if cur is None:
            continue
        try:
            dangers = _json.loads(cur["dangers"] or "[]")
        except Exception:
            dangers = []
        dangers = [d for d in dangers if d.get("src") != "findings"]
        for f in items:
            dangers.append({
                "rule_name": f["title"], "severity": f["severity"],
                "rule_type": f["detector"], "src": "findings",
                "matched": (f["evidence"] or "")[:160],
            })
        st.conn.execute(
            "UPDATE http_sessions SET dangers=?, danger_count=? WHERE task_id=? AND pair_id=?",
            (_json.dumps(dangers, ensure_ascii=False), len(dangers), task_id, pair_id))
        touched += 1
    if touched:
        st.conn.commit()
    return touched


def _run_detection(task_id):
    """解析完成后触发检测管线（M1.5 接线点）：串行跑 Stage 3+4，产出 findings。"""
    try:
        return StageRunner(_storage()).run_all_stages(task_id)
    except Exception as e:
        import traceback
        _log(f"[detect error] {task_id} {e}\n{traceback.format_exc()}")
        return {"error": str(e)}


@app.get("/")
def index():
    resp = send_from_directory(app.static_folder, "index.html")
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.post("/api/upload")
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(code=1, msg="未选择文件")
    name = f.filename.replace("\\", "/").split("/")[-1]
    save_to = UPLOADS / f"upload_{int(__import__('time').time() * 1000)}_{name}"
    f.save(save_to)

    sslkeys = request.files.get("sslkeys")
    ssl_path = None
    if sslkeys and sslkeys.filename:
        ssl_path = UPLOADS / f"sslkeys_{int(__import__('time').time()*1000)}.log"
        sslkeys.save(ssl_path)

    def work():
        st = _storage()
        key = str(save_to)
        task_id = f"task_{int(__import__('time').time() * 1000)}"
        try:
            PARSE_PROGRESS[key] = 0
            tid, sessions, _elapsed, pkts = _parse_and_scan(save_to, task_id, name, progress_key=key,
                            keylog=str(ssl_path) if ssl_path else None)
            # 解析+扫描完成 → 进入"检测中"，别让前端以为已经全部就绪
            _storage().finish_task(tid, sessions, status="detecting", packet_count=pkts)
            _run_detection(tid)
            _sync_session_risk(tid)
            _storage().finish_task(tid, sessions, status="done")
        except Exception as e:
            import traceback
            _log(f"[analyze error] {e}\n{traceback.format_exc()}")
        finally:
            PARSE_PROGRESS.pop(key, None)

    threading.Thread(target=work, daemon=True).start()
    return jsonify(code=0, msg="解析任务已提交")


@app.post("/api/parse_local")
def parse_local():
    """指定本地 pcap/pcapng 路径直接解析，不复制文件（文件留在原处）。"""
    data = request.get_json(silent=True) or {}
    raw = (data.get("path") or "").strip().strip('"').strip("'")
    if not raw:
        return jsonify(code=1, msg="请填写 pcap/pcapng 文件路径"), 400
    p = Path(raw)
    if not p.is_file():
        return jsonify(code=1, msg=f"文件不存在: {raw}"), 400
    name = p.name
    keylog = (data.get("keylog") or "").strip().strip('"').strip("'")
    if keylog and not Path(keylog).is_file():
        return jsonify(code=1, msg=f"keylog 文件不存在: {keylog}"), 400

    def work():
        st = _storage()
        key = str(p)
        task_id = f"task_{int(__import__('time').time() * 1000)}"
        try:
            PARSE_PROGRESS[key] = 0
            tid, sessions, _elapsed, pkts = _parse_and_scan(p, task_id, name, progress_key=key, keylog=keylog or None)
            _storage().finish_task(tid, sessions, status="detecting", packet_count=pkts)
            _run_detection(tid)
            _sync_session_risk(tid)
            _storage().finish_task(tid, sessions, status="done")
        except Exception as e:
            import traceback
            _log(f"[analyze error] {e}\n{traceback.format_exc()}")
        finally:
            PARSE_PROGRESS.pop(key, None)

    threading.Thread(target=work, daemon=True).start()
    return jsonify(code=0, msg="解析任务已提交")


@app.get("/api/fs")
def fs_browse():
    """浏览主机目录，供「指定并解析」选择 pcap 文件（仅列目录与抓包文件）。"""
    PCAP_EXT = {".pcap", ".pcapng", ".cap"}
    d = (request.args.get("dir") or "").strip().strip('"')
    if not d:
        drives = [f"{c}:\\" for c in string.ascii_uppercase if Path(f"{c}:\\").exists()]
        return jsonify(code=0, data={"drives": drives, "cur": "", "parent": None,
                                     "dirs": [], "files": []})
    p = Path(d)
    if not p.exists():
        return jsonify(code=1, msg="路径不存在"), 400
    if p.is_file():
        p = p.parent
    dirs, files = [], []
    try:
        for e in p.iterdir():
            try:
                if e.is_dir():
                    dirs.append(e.name)
                elif e.suffix.lower() in PCAP_EXT:
                    files.append({"name": e.name, "size": e.stat().st_size})
            except OSError:
                continue
    except OSError as e:
        return jsonify(code=1, msg=f"无法访问: {e}"), 400
    parent = str(p.parent) if p.parent != p else None
    return jsonify(code=0, data={
        "cur": str(p), "parent": parent,
        "dirs": sorted(dirs, key=str.lower),
        "files": sorted(files, key=lambda x: x["name"].lower()),
        "drives": [],
    })


@app.post("/api/tasks/delete")
def tasks_delete():
    """删除任务：清库 + 删上传的 pcap 原文件 + VACUUM 回收磁盘。"""
    data = request.get_json(silent=True) or {}
    task_id = data.get("task_id") or request.args.get("task_id")
    if not task_id:
        return jsonify(code=1, msg="缺少 task_id"), 400
    st = _storage()
    tl = {t["id"]: t for t in st.list_tasks()}
    t = tl.get(task_id)
    if not t:
        return jsonify(code=1, msg="任务不存在"), 404
    if t.get("status") == "running":
        return jsonify(code=1, msg="任务解析中，等完成后再删"), 400
    n = st.delete_task(task_id)
    removed_pcap = False
    pcap = t.get("pcap_path")
    if pcap:
        pkts.remove_split(pcap)     # 预切分目录一并清理
        p = Path(pcap)
        if p.exists() and str(p).startswith(str(UPLOADS)):
            try:
                p.unlink()
                removed_pcap = True
            except OSError:
                pass
    return jsonify(code=0, data={"task_id": task_id, "sessions_deleted": n, "pcap_removed": removed_pcap})


# ---------- 一键重扫 ----------
_RESCAN_LOCK = threading.Lock()


@app.post("/api/rescan")
def rescan():
    """用当前规则库重扫任务（全部或指定单个），完成后删除旧任务、保留新结果。"""
    data = request.get_json(silent=True) or {}
    task_id = data.get("task_id")
    if not _RESCAN_LOCK.acquire(blocking=False):
        return jsonify(code=1, msg="已有重扫在进行中，请稍候")
    st = _storage()
    tl = {t["id"]: t for t in st.list_tasks()}
    if task_id:
        if task_id not in tl:
            _RESCAN_LOCK.release()
            return jsonify(code=1, msg="任务不存在"), 404
        targets = [tl[task_id]]
    else:
        targets = [t for t in tl.values() if t.get("status") != "running"]
    if not targets:
        _RESCAN_LOCK.release()
        return jsonify(code=0, msg="没有可重扫的任务")

    def work():
        try:
            for t in targets:
                pcap = t.get("pcap_path")
                if not pcap or not Path(pcap).exists():
                    print("[rescan] pcap 缺失，跳过:", t["name"])
                    continue
                try:
                    new_task_id = f"task_{int(__import__('time').time() * 1000)}"
                    _parse_and_scan(pcap, new_task_id, t.get("name", ""))
                    _storage().delete_task(t["id"])
                    print("[rescan] 完成:", t["name"])
                except Exception as e:
                    print("[rescan error]", t["name"], e)
        finally:
            _RESCAN_LOCK.release()

    threading.Thread(target=work, daemon=True).start()
    return jsonify(code=0, msg=f"已提交重扫（{len(targets)} 个任务），新结果以 running 状态出现")


@app.get("/api/tasks")
def tasks():
    tl = _storage().list_tasks()
    for t in tl:
        if t.get("status") == "running" and t.get("pcap_path"):
            t["progress_rows"] = PARSE_PROGRESS.get(t["pcap_path"], 0)
    return jsonify(code=0, data=tl)


@app.get("/api/sessions")
def sessions():
    st = _storage()
    task_id = request.args.get("task_id", "latest")
    if task_id == "latest":
        tl = st.list_tasks()
        if not tl:
            return jsonify(code=0, data={"total": 0, "rows": []})
        task_id = tl[0]["id"]
    page = max(1, request.args.get("page", 1, type=int))
    size = min(200, request.args.get("size", 20, type=int))
    kw = request.args.get("keyword") or None
    risk = request.args.get("risk") == "1"
    return jsonify(code=0, data={
        "task_id": task_id,
        "total": st.count_sessions(task_id, kw, risk=risk),
        "rows": st.show_sessions(task_id, limit=size, offset=(page - 1) * size, keyword=kw, risk=risk),
        "risk_overview": st.risk_overview(task_id),
    })


@app.get("/api/session/<task_id>/<path:pair_id>")
def session_detail(task_id, pair_id):
    row = _storage().get_session_bodies(task_id, pair_id)
    if not row:
        return jsonify(code=404, msg="会话不存在"), 404
    # 二进制 body 的 hex 只回传预览（前端展示用），完整 hex 留在服务端扫描
    if row.get("req_body_hex"):
        row["req_body_hex"] = row["req_body_hex"][:8192]   # 前 4KB 字节
    if row.get("dangers"):
        import json as _json
        try:
            row["dangers"] = _json.loads(row["dangers"])
        except Exception:
            row["dangers"] = []
    else:
        row["dangers"] = []
    return jsonify(code=0, data=row)


# ---------- 规则库 API ----------
# ---------- 风险检测 API ----------
_SEV_ORDER = {"严重": 0, "高危": 1, "中危": 2, "低危": 3, "信息": 4}


@app.get("/api/risks")
def risks():
    """某任务全部规则命中，逐条列出（按严重度排序，支持过滤分页）。"""
    import json as _json

    st = _storage()
    task_id = request.args.get("task_id", "latest")
    if task_id == "latest":
        tl = st.list_tasks()
        if not tl:
            return jsonify(code=0, data={"task_id": None, "total": 0, "rows": [], "overview": []})
        task_id = tl[0]["id"]
    sev = request.args.get("severity") or ""
    kw = (request.args.get("keyword") or "").lower()
    page = max(1, request.args.get("page", 1, type=int))
    size = min(200, request.args.get("size", 20, type=int))

    hits = []
    for row in st.iter_dangers(task_id):
        try:
            dangers = _json.loads(row["dangers"] or "[]")
        except Exception:
            continue
        for dg in dangers:
            item = {
                "pair_id": row["pair_id"], "method": row["method"], "uri": row["uri"],
                "client_ip": row["client_ip"], "request_time": row["request_time"],
                "severity": dg.get("severity", "中危"), "rule_name": dg.get("rule_name", ""),
                "rule_type": dg.get("rule_type", ""), "matched": dg.get("matched", ""),
            }
            if sev and item["severity"] != sev:
                continue
            if kw and kw not in (item["rule_name"] + item["rule_type"] + item["uri"] + item["matched"]).lower():
                continue
            hits.append(item)
    hits.sort(key=lambda h: _SEV_ORDER.get(h["severity"], 9))
    return jsonify(code=0, data={
        "task_id": task_id,
        "total": len(hits),
        "rows": hits[(page - 1) * size: page * size],
        "overview": st.risk_overview(task_id),
    })


@app.post("/api/detect/rerun")
def detect_rerun():
    """对已有任务重跑检测（解析结果不变，只重算 findings）。"""
    data = request.get_json(silent=True) or {}
    tid = data.get("task_id") or request.args.get("task_id")
    st = _storage()
    tasks = {t["id"]: t for t in st.list_tasks()}
    if not tid or tid == "latest":
        tid = next(iter(tasks), None)
    if not tid or tid not in tasks:
        return jsonify(code=1, msg="任务不存在"), 404
    res = _run_detection(tid)
    _sync_session_risk(tid)
    if isinstance(res, dict) and res.get("error"):
        return jsonify(code=1, msg="检测失败：" + res["error"]), 500
    total = sum((r or {}).get("findings", 0) for r in res.values() if isinstance(r, dict))
    return jsonify(code=0, data={"task_id": tid, "findings": total, "stages": res})


_DETECTOR_LABELS = {}


def _detector_labels():
    """检测器 id → 中文名。以注册表为准，一次性缓存。"""
    if _DETECTOR_LABELS:
        return _DETECTOR_LABELS
    try:
        from traffic_engine.detect import get_registry as _gr
        for d in _gr().all():
            _DETECTOR_LABELS[d.id] = d.label or d.id
    except Exception:
        pass
    _DETECTOR_LABELS.setdefault("signature", "规则命中检测器")
    return _DETECTOR_LABELS


@app.get("/api/rules/all")
def rules_all():
    """统一规则库：签名之外的检测规则（行为/协议异常/启发式），供规则库页一处管理。"""
    from traffic_engine.detect import rules_store as rs
    labels = _detector_labels()
    groups, feats = [], {}
    for det in rs.RULE_DETECTORS:
        fmap = rs.FEATURES.get(det, {})
        feats[det] = {k: {"label": v[0], "doc": v[1]} for k, v in fmap.items()}
        items = []
        for i, r in enumerate(rs.load_rules(det)):
            conds = []
            for c in r.get("all_of") or []:
                name = fmap.get(c.get("f"), (c.get("f"), ""))[0]
                conds.append(f"{name} {c.get('op')} {c.get('v')}")
            items.append({
                "index": i,
                "name": r.get("name"),
                "severity": r.get("severity") or "中危",
                "scope": r.get("scope") or "session",
                "min_samples": r.get("min_samples") or 1,
                "score": r.get("score"),
                "cond_text": " · ".join(conds),
                "raw": r,
            })
        groups.append({
            "detector": det,
            "label": labels.get(det, det),
            "file": f"data/rules/{det}.yaml",
            "rules": items,
        })
    return jsonify(code=0, data={"groups": groups, "features": feats, "ops": list(rs.OPS)})


@app.get("/api/rules/hits")
def rules_hits():
    """按规则名聚合 findings.meta.hits 命中数，供规则表「命中」列与跳转取证。"""
    import json as _json
    from traffic_engine.detect import rules_store as rs
    tid = request.args.get("task_id") or ""
    st = _storage()
    if tid:
        rows = st.conn.execute("SELECT detector, meta, title FROM findings WHERE task_id=?", (tid,)).fetchall()
    else:
        rows = st.conn.execute("SELECT detector, meta, title FROM findings").fetchall()
    idmap = {}
    for det in rs.RULE_DETECTORS:
        idmap[det] = {r.get("id"): r.get("name") for r in rs.load_rules(det) if r.get("id")}
    hits = {}
    for r in rows:
        try:
            m = _json.loads(r["meta"]) if r["meta"] else {}
        except Exception:
            m = {}
        names = {h.get("name") or h.get("desc") for h in (m.get("hits") or [])}
        rid = m.get("rule_id")
        if rid:
            names.add(idmap.get(r["detector"], {}).get(rid))
        if isinstance(m.get("rule"), str):
            names.add(m["rule"])
        if not names and r["detector"] in idmap:
            names.add(r["title"])
        for name in names:
            if not name:
                continue
            d = hits.setdefault(r["detector"], {})
            d[name] = d.get(name, 0) + 1
    return jsonify(code=0, data={"task_id": tid, "hits": hits})


@app.get("/api/rules/<det>")
def rules_get(det):
    """某检测器的规则集 + 可用特征。"""
    from traffic_engine.detect import rules_store as rs
    if det not in rs.RULE_DETECTORS:
        return jsonify(code=1, msg="该检测器没有可编辑规则"), 404
    return jsonify(code=0, data={
        "rules": rs.load_rules(det),
        "features": {k: {"label": v[0], "doc": v[1]}
                     for k, v in rs.FEATURES.get(det, {}).items()},
        "ops": list(rs.OPS),
    })


@app.post("/api/rules/<det>")
def rules_set(det):
    from traffic_engine.detect import rules_store as rs
    if det not in rs.RULE_DETECTORS:
        return jsonify(code=1, msg="该检测器没有可编辑规则"), 404
    d = request.get_json(silent=True) or {}
    rules = d.get("rules")
    if not isinstance(rules, list):
        return jsonify(code=1, msg="rules 需为数组"), 400
    clean = []
    for r in rules:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        conds = [c for c in (r.get("all_of") or []) if c.get("f") in rs.FEATURES.get(det, {})]
        if not conds:
            continue
        clean.append({
            "id": r.get("id") or r["name"][:20],
            "name": r["name"],
            "severity": r.get("severity") or "中危",
            "scope": r.get("scope") or "session",
            "min_samples": int(r.get("min_samples") or 1),
            "score": r.get("score"),
            "all_of": conds,
        })
    if not clean:
        return jsonify(code=1, msg="没有有效规则（至少一条条件）"), 400
    rs.save_rules(det, clean)
    return jsonify(code=0, data={"count": len(clean)})


@app.get("/api/version")
def version():
    """进程信息：用来确认 5002 上跑的是不是最新代码（排查"改了没生效"）。"""
    import os
    f = Path(__file__)
    started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(getattr(app, "_started_at", 0)))
    return jsonify(code=0, data={
        "pid": os.getpid(),
        "started_at": started,
        "app_mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(f.stat().st_mtime)),
        "has_packet_count": callable(globals().get("_count_packets")),
        "marker": "v6",
    })


@app.get("/api/lists")
def lists_all():
    """可编辑词表：默认只回元信息，full=1 时带上全部词条（管理中心编辑用）。"""
    from traffic_engine.detect import lists as dl
    dl.ensure_files()
    data = dl.info()
    if request.args.get("full") in ("1", "true", "yes"):
        for item in data:
            item["lines"] = dl.get(item["name"])
    return jsonify(code=0, data=data)


@app.post("/api/lists/<name>")
def list_set(name):
    """整表覆盖写回 data/lists/<name>.txt（一行一条）。"""
    from traffic_engine.detect import lists as dl
    d = request.get_json(silent=True) or {}
    lines = d.get("lines")
    if isinstance(lines, str):
        lines = lines.splitlines()
    if not isinstance(lines, list):
        return jsonify(code=1, msg="lines 需为数组"), 400
    try:
        saved = dl.set_lines(name, lines)
    except KeyError:
        return jsonify(code=1, msg="清单不存在"), 404
    return jsonify(code=0, data={"name": name, "count": len(saved)})


@app.get("/api/detectors")
def detectors_list():
    """检测器目录：id / 中文名 / 是否启用 / 档位。前端画按钮和开关用。"""
    from traffic_engine.detect.registry import catalog
    return jsonify(code=0, data=catalog())


@app.post("/api/detectors/<det_id>")
def detector_toggle(det_id):
    """启用/停用某个检测器（写回 detectors.yaml，保留注释）。"""
    from traffic_engine.detect import settings as dsettings
    from traffic_engine.detect import registry as dreg
    d = request.get_json(silent=True) or {}
    if det_id not in dreg.BUILTIN:
        return jsonify(code=1, msg="检测器不存在"), 404
    if "enabled" in d:
        dsettings.set_enabled(det_id, bool(d["enabled"]))
    if "level" in d:
        dsettings.set_level(det_id, int(d["level"]))
    if "params" in d and isinstance(d["params"], dict):
        dsettings.set_params(det_id, d["params"])
    dreg.get_registry(dreg.load_config())      # 立刻重建，下一次检测生效
    return jsonify(code=0, data={"id": det_id})


@app.post("/api/detectors/<det_id>/run")
def detector_run_one(det_id):
    """只跑指定检测器（调试用），产出覆盖该检测器在本任务的 findings。"""
    d = request.get_json(silent=True) or {}
    st = _storage()
    tid = d.get("task_id") or request.args.get("task_id")
    if not tid or tid == "latest":
        tasks = st.list_tasks()
        tid = tasks[0]["id"] if tasks else None
    if not tid:
        return jsonify(code=1, msg="没有任务"), 400
    res = StageRunner(st).run_one(tid, det_id)
    if res.get("status") == "missing":
        return jsonify(code=1, msg="检测器未启用或不存在"), 404
    return jsonify(code=0, data={"task_id": tid, "result": res})


@app.get("/api/findings")
def findings():
    """风险页唯一数据源（M1.5 收口）：列出检测框架产出的 findings，支持过滤分页。"""
    st = _storage()
    task_id = request.args.get("task_id", "latest")
    if task_id == "latest":
        tl = st.list_tasks()
        if not tl:
            return jsonify(code=0, data={"task_id": None, "total": 0,
                                         "rows": [], "overview": [], "detectors": []})
        task_id = tl[0]["id"]
    sev = request.args.get("severity") or ""
    det = request.args.get("detector") or ""
    status = request.args.get("status") or ""
    kw = (request.args.get("keyword") or "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    size = min(200, request.args.get("size", 20, type=int))
    data = st.list_findings(task_id, severity=sev or None, detector=det or None,
                            status=status or None, keyword=kw or None, page=page, size=size)
    detectors = [r["detector"] for r in st.conn.execute(
        "SELECT DISTINCT detector FROM findings WHERE task_id=?", (task_id,)).fetchall()]
    labels = _detector_labels()
    for r in data["rows"]:
        r["detector_label"] = labels.get(r.get("detector"), r.get("detector") or "")
    overview = st.findings_overview(task_id)
    for o in overview:
        o["detector_label"] = labels.get(o.get("detector"), o.get("detector") or "")
    task_meta = next((t for t in st.list_tasks() if t["id"] == task_id), {})
    return jsonify(code=0, data={
        "task_id": task_id, "task_status": task_meta.get("status"),
        "total": data["total"], "rows": data["rows"],
        "overview": overview,
        "detectors": [{"id": d, "label": labels.get(d, d)} for d in detectors],
        "all_detectors": [{"id": k, "label": v} for k, v in labels.items()],
    })


@app.get("/api/findings/<int:fid>")
def finding_detail(fid):
    """单条检测产出的完整信息：不截断的证据、meta、以及可回看的关联会话。"""
    import json as _json
    st = _storage()
    r = st.conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if r is None:
        return jsonify(code=1, msg="不存在"), 404
    f = dict(r)
    try:
        f["meta"] = _json.loads(f.get("meta") or "{}")
    except Exception:
        f["meta"] = {}
    f["detector_label"] = _detector_labels().get(f.get("detector"), f.get("detector"))

    rows = []
    if f.get("session_id"):
        rows = st.conn.execute(
            "SELECT pair_id,method,uri,status_code,client_ip,request_time FROM http_sessions "
            "WHERE task_id=? AND pair_id=? LIMIT 1", (f["task_id"], f["session_id"])).fetchall()
    if not rows and f.get("entity_type") == "ip" and f.get("entity"):
        rows = st.conn.execute(
            "SELECT pair_id,method,uri,status_code,client_ip,request_time FROM http_sessions "
            "WHERE task_id=? AND client_ip=? ORDER BY request_time LIMIT 30",
            (f["task_id"], f["entity"])).fetchall()
    return jsonify(code=0, data={"finding": f, "sessions": [dict(x) for x in rows]})


@app.post("/api/findings/<int:fid>/status")
def finding_status(fid):
    """风险页治理回写：确认 / 误报 / 白名单。"""
    d = request.get_json(silent=True) or {}
    status = (d.get("status") or "").strip()
    allowed = {"new", "confirmed", "false_positive", "whitelisted"}
    if status not in allowed:
        return jsonify(code=1, msg=f"status 须为 {sorted(allowed)}"), 400
    _storage().set_finding_status(fid, status)
    return jsonify(code=0, msg="已更新")


@app.get("/api/dashboard")
def dashboard():
    """仪表盘聚合：默认最新任务，可传 task_id。"""
    st = _storage()
    tasks = st.list_tasks()
    if not tasks:
        return jsonify(code=0, data={"empty": True})
    task_id = request.args.get("task_id", "latest")
    if task_id in (None, "", "latest"):
        task_id = tasks[0]["id"]
    t = next((x for x in tasks if x["id"] == task_id), None)
    if t is None:
        return jsonify(code=1, msg="任务不存在"), 404
    d = st.dashboard(task_id)
    d["task_id"] = task_id
    d["task_name"] = t["name"]
    d["created_at"] = t["created_at"]
    d["task_overview"] = st.task_overview()
    return jsonify(code=0, data=d)


@app.get("/api/profile")
def profile():
    """威胁画像：时间 × 方向（入站/出站/横向）双线序列 + 分 IP 迷你序列。"""
    st = _storage()
    tasks = st.list_tasks()
    if not tasks:
        return jsonify(code=0, data={"empty": True})
    task_id = request.args.get("task_id", "latest")
    if task_id in (None, "", "latest"):
        task_id = tasks[0]["id"]
    t = next((x for x in tasks if x["id"] == task_id), None)
    if t is None:
        return jsonify(code=1, msg="任务不存在"), 404
    d = st.threat_profile(task_id)
    d["task_id"] = task_id
    d["task_name"] = t["name"]
    return jsonify(code=0, data=d)


@app.get("/api/rules")
def rules_list():
    rs = _rule_store()
    return jsonify(code=0, data={"list": rs.list_rules(), "validate": rs.validate_all()})


@app.post("/api/rules")
def rules_create():
    data = request.get_json(silent=True) or {}
    try:
        rule = _rule_store().create_rule(data)
    except Exception as e:
        return jsonify(code=1, msg=str(e)), 400
    return jsonify(code=0, data=rule)


@app.put("/api/rules/<rule_id>")
def rules_update(rule_id):
    data = request.get_json(silent=True) or {}
    try:
        rule = _rule_store().update_rule(rule_id, data)
    except ValueError as e:
        return jsonify(code=1, msg=str(e)), 400
    return jsonify(code=0, data=rule)


@app.delete("/api/rules/<rule_id>")
def rules_delete(rule_id):
    try:
        _rule_store().delete_rule(rule_id)
    except ValueError as e:
        return jsonify(code=1, msg=str(e)), 400
    return jsonify(code=0)


@app.post("/api/rules/<rule_id>/toggle")
def rules_toggle(rule_id):
    data = request.get_json(silent=True) or {}
    rule = _rule_store().toggle_enabled(rule_id, bool(data.get("enabled", True)))
    return jsonify(code=0, data=rule)


@app.get("/api/export")
def export():
    st = _storage()
    task_id = request.args.get("task_id", "latest")
    if task_id == "latest":
        tl = st.list_tasks()
        if not tl:
            return jsonify(code=1, msg="暂无任务"), 404
        task_id = tl[0]["id"]
    text = st.export_text(task_id)
    return send_file(
        __import__("io").BytesIO(text.encode("utf-8")),
        as_attachment=True,
        download_name=f"traffic_{task_id}.txt",
        mimetype="text/plain; charset=utf-8",
    )


# ---------- 数据包浏览器 API ----------
PRESET_FILTERS = [
    {"label": "全部流量", "expr": ""},
    {"label": "TCP 流量", "expr": "tcp"},
    {"label": "UDP 流量", "expr": "udp"},
    {"label": "HTTP 流量", "expr": "http"},
    {"label": "TLS/SSL 加密流量", "expr": "tls || ssl"},
    {"label": "DNS 查询", "expr": "dns"},
    {"label": "ICMP (ping)", "expr": "icmp"},
    {"label": "ARP", "expr": "arp"},
    {"label": "仅 IPv4", "expr": "ip"},
    {"label": "仅 IPv6", "expr": "ipv6"},
    {"label": "重传/丢包异常", "expr": "tcp.analysis.flags"},
]


@app.get("/api/packets/presets")
def packet_presets():
    return jsonify(code=0, data=PRESET_FILTERS)


@app.get("/api/packets")
def packet_list():
    st = _storage()
    pcap = pkts.resolve_pcap(st, request.args.get("task_id", "latest"))
    if not pcap or not Path(pcap).exists():
        return jsonify(code=1, msg="找不到对应的 pcap 文件"), 404
    page = max(1, request.args.get("page", 1, type=int))
    size = min(200, request.args.get("size", 50, type=int))
    flt = (request.args.get("filter") or "").strip()
    d = pkts.list_packets(pcap, page=page, size=size, display_filter=flt)
    if d["error"]:
        return jsonify(code=1, msg="过滤器错误: " + d["error"])
    return jsonify(code=0, data={**d, "pcap": pcap})


@app.get("/api/packet/tree")
def packet_tree_api():
    st = _storage()
    pcap = pkts.resolve_pcap(st, request.args.get("task_id", "latest"))
    frame = request.args.get("frame", type=int)
    if not pcap or not frame:
        return jsonify(code=1, msg="缺少参数"), 400
    d = pkts.packet_tree(pcap, frame)
    if d["error"]:
        return jsonify(code=1, msg=d["error"]), 400
    return jsonify(code=0, data=d)


@app.get("/api/packet/hex")
def packet_hex_api():
    st = _storage()
    pcap = pkts.resolve_pcap(st, request.args.get("task_id", "latest"))
    frame = request.args.get("frame", type=int)
    if not pcap or not frame:
        return jsonify(code=1, msg="缺少参数"), 400
    d = pkts.packet_hex(pcap, frame)
    if d["error"]:
        return jsonify(code=1, msg=d["error"]), 400
    return jsonify(code=0, data=d)


@app.get("/api/packet/detail")
def packet_detail_api():
    """协议树 + 字节视图一次返回（单次 tshark 调用）。"""
    st = _storage()
    pcap = pkts.resolve_pcap(st, request.args.get("task_id", "latest"))
    frame = request.args.get("frame", type=int)
    if not pcap or not frame:
        return jsonify(code=1, msg="缺少参数"), 400
    d = pkts.packet_detail(pcap, frame)
    if d["error"]:
        return jsonify(code=1, msg=d["error"]), 400
    return jsonify(code=0, data=d)


@app.get("/api/packet/follow")
def packet_follow_api():
    st = _storage()
    pcap = pkts.resolve_pcap(st, request.args.get("task_id", "latest"))
    frame = request.args.get("frame", type=int)
    if not pcap or not frame:
        return jsonify(code=1, msg="缺少参数"), 400
    info = pkts.packet_stream_info(pcap, frame)
    if not info:
        return jsonify(code=2, msg="该包不属于任何 TCP/UDP 流")
    d = pkts.follow_stream(pcap, info["transport"], info["stream"])
    if d.get("error"):
        return jsonify(code=1, msg=d["error"]), 400
    d["transport"], d["stream"], d["frame"] = info["transport"], info["stream"], frame
    return jsonify(code=0, data=d)


EXTRACT_DIR = DATA / "extracted"
EXTRACT_DIR.mkdir(parents=True, exist_ok=True)


@app.post("/api/extract")
def extract_from_stream():
    """从某帧所属的 TCP/UDP 流里按签名提取文件（如上传的 RAR/图片）。"""
    data = request.get_json(silent=True) or {}
    st = _storage()
    pcap = pkts.resolve_pcap(st, data.get("task_id") or request.args.get("task_id", "latest"))
    frame = data.get("frame") or request.args.get("frame", type=int)
    if not pcap or not frame:
        return jsonify(code=1, msg="缺少参数"), 400
    info = pkts.packet_stream_info(pcap, frame)
    if not info:
        return jsonify(code=2, msg="该包不属于任何 TCP/UDP 流")
    payloads, err = pkts.follow_stream_raw(pcap, info["transport"], info["stream"])
    if err:
        return jsonify(code=1, msg=err), 400
    if not payloads:
        return jsonify(code=2, msg="这条流没有可提取的负载")
    raw = b"".join(b for _, b in payloads)
    frames = [f for f, _ in payloads]
    results = extract_from_bytes(raw, str(EXTRACT_DIR), url=f"{info['transport']} stream {info['stream']}")
    for r in results:
        r["download"] = "/api/extract/download/" + r["filename"]
    return jsonify(code=0, data={
        "transport": info["transport"], "stream": info["stream"],
        "frames": frames, "total_bytes": len(raw), "results": results,
    })


@app.get("/api/extract/files")
def extract_files():
    items = []
    for f in sorted(EXTRACT_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:100]:
        items.append({"name": f.name, "size": f.stat().st_size,
                      "download": "/api/extract/download/" + f.name})
    return jsonify(code=0, data=items)


@app.get("/api/extract/download/<path:filename>")
def extract_download(filename):
    return send_from_directory(str(EXTRACT_DIR), filename, as_attachment=True)


# ---------------- 实时抓包（Go sidecar，见 realtime.py） ----------------

# ---- 微批实时检测：每 30s 把环形缓冲新增时间窗送现有解析+检测流水线 ----
from collections import OrderedDict, deque  # noqa: E402

_RT = {
    "thread": None,
    "stop": threading.Event(),
    "wm": 0.0,                 # 已处理到的 epoch 水位
    "seen": OrderedDict(),     # 告警去重键 -> 时间（10 分钟 TTL）
    "alerts": deque(maxlen=200),
    "aid": 0,
    "tasks": deque(),          # (task_id, pcap_path)，保留上限 12 个自动清理
}


def _rt_alerts_collect(tid):
    """把本窗口 findings 去重后推入告警流。键=(检测器,标题,客户端IP,URI)。"""
    st = _storage()
    rows = st.conn.execute(
        "SELECT f.id, f.detector, f.severity, f.title, f.evidence, "
        "s.client_ip, s.uri FROM findings f "
        "LEFT JOIN http_sessions s ON s.task_id=f.task_id AND s.pair_id=f.session_id "
        "WHERE f.task_id=?", (tid,)).fetchall()
    now = time.time()
    for r in rows:
        key = (r["detector"], r["title"], r["client_ip"] or "", r["uri"] or "")
        old = _RT["seen"].get(key)
        if old and now - old < 600:
            continue
        _RT["seen"][key] = now
        _RT["aid"] += 1
        _RT["alerts"].append({
            "id": _RT["aid"], "ts": now, "fid": r["id"], "task_id": tid,
            "sev": r["severity"], "detector": r["detector"], "title": r["title"],
            "src": r["client_ip"] or "", "uri": r["uri"] or "",
            "evidence": (r["evidence"] or "")[:160]})
    for k in [k for k, t in _RT["seen"].items() if now - t > 600]:
        _RT["seen"].pop(k, None)
    while len(_RT["seen"]) > 5000:
        _RT["seen"].popitem(last=False)


def _rt_detect_loop():
    import realtime as rt
    try:  # 起步水位=当前最新，不回溯历史缓冲
        ring = rt._get("/api/ring")
        _RT["wm"] = max([f.get("last") or 0 for f in (ring.get("files") or [])] or [0])
    except Exception:
        pass
    while not _RT["stop"].wait(30):
        try:
            rt.ensure()
            if rt._get("/api/config").get("sessMode") != "live":
                continue
            ring = rt._get("/api/ring")
            newest = max([f.get("last") or 0 for f in (ring.get("files") or [])] or [0])
            if newest <= _RT["wm"]:
                continue
            since = _RT["wm"]
            snap = rt.snapshot(since=since)
            _RT["wm"] = newest
            p = Path(snap)
            tid = f"rt_{int(time.time() * 1000)}"
            name = f"实时检测 {time.strftime('%H:%M:%S')}"
            tid, sessions, _el, pkts_n = _parse_and_scan(p, tid, name)
            _storage().finish_task(tid, sessions, status="detecting", packet_count=pkts_n)
            _run_detection(tid)
            _sync_session_risk(tid)
            _storage().finish_task(tid, sessions, status="done")
            _rt_alerts_collect(tid)
            _RT["tasks"].append((tid, str(p)))
            while len(_RT["tasks"]) > 12:
                old_tid, old_path = _RT["tasks"].popleft()
                try:
                    _storage().delete_task(old_tid)
                    pkts.remove_split(old_path)
                    Path(old_path).unlink(missing_ok=True)
                except Exception:
                    pass
        except Exception as e:
            _log(f"[rt-detect] {e}")


def _start_rt_detect():
    t = _RT["thread"]
    if t is not None and t.is_alive():
        return
    _RT["stop"].clear()
    _RT["thread"] = threading.Thread(target=_rt_detect_loop, daemon=True)
    _RT["thread"].start()


@app.get("/api/realtime/alerts")
def realtime_alerts():
    after = int(request.args.get("after") or 0)
    return jsonify(code=0, data=[a for a in _RT["alerts"] if a["id"] > after])


@app.get("/api/realtime/config")
def realtime_config():
    """按需拉起采集端，返回前端直连的 base url。"""
    import realtime as rt
    try:
        base = rt.ensure()
        _start_rt_detect()
        return jsonify(code=0, data={"base": base})
    except Exception as e:
        _log(f"[realtime] {e}")
        return jsonify(code=1, msg=str(e)), 500


@app.post("/api/realtime/analyze")
def realtime_analyze():
    """把当前环形缓冲合并成快照 pcap，走现有解析+检测流水线。"""
    import realtime as rt
    try:
        snap = rt.snapshot()
    except Exception as e:
        return jsonify(code=1, msg=str(e)), 400
    p = Path(snap)
    if not p.is_file():
        return jsonify(code=1, msg=f"快照文件不存在: {snap}"), 400
    name = f"实时抓包 {time.strftime('%m-%d %H:%M:%S')}"

    def work():
        task_id = f"task_{int(time.time() * 1000)}"
        key = str(p)
        try:
            PARSE_PROGRESS[key] = 0
            tid, sessions, _elapsed, pkts = _parse_and_scan(
                p, task_id, name, progress_key=key)
            _storage().finish_task(tid, sessions, status="detecting", packet_count=pkts)
            _run_detection(tid)
            _sync_session_risk(tid)
            _storage().finish_task(tid, sessions, status="done")
        except Exception as e:
            import traceback
            _log(f"[realtime analyze] {e}\n{traceback.format_exc()}")
        finally:
            PARSE_PROGRESS.pop(key, None)

    threading.Thread(target=work, daemon=True).start()
    return jsonify(code=0, msg="已提交分析", data={"path": snap, "name": name})


@app.post("/api/shutdown")
def shutdown_server():
    """停止服务（等效双击 stop_web.bat）：响应返回后自行退出进程。"""
    import os
    import time as _time

    def _exit():
        _time.sleep(0.8)
        try:
            _RT["stop"].set()
            probe_center.stop()
            import realtime as rt
            rt.stop()
        except Exception:
            pass
        os._exit(0)

    threading.Thread(target=_exit, daemon=True).start()
    return jsonify(code=0, msg="服务已停止")


# 中心探针通道（阶段①–③）：注册/心跳/拉节奏/分片摄入/采样扇入/保留策略
import probe_center  # noqa: E402
probe_center.init(app, {
    "storage": _storage, "parse": _parse_and_scan, "detect": _run_detection,
    "sync": _sync_session_risk, "alerts": _rt_alerts_collect, "log": _log, "data": DATA,
})


if __name__ == "__main__":
    _port = int(os.environ.get("TP_PORT") or 5002)   # 与便携版同机并行时设 TP_PORT 避让
    print("=" * 52)
    print("  流量分析专项平台 Web（探针版中心）")
    print(f"  http://127.0.0.1:{_port}")
    print("=" * 52)
    app.run(host="0.0.0.0", port=_port, use_reloader=False, threaded=True)
