# -*- coding: utf-8 -*-
"""中心探针通道：注册/心跳/长轮询下发/分片摄入/采样扇入/详情往返/保留策略。

所有连接均由探针主动出站发起（穿 NAT）；拉语义=中心经 poll 下发 pull(since)，
中心摄入落盘提交后才发下一轮 pull → 天然背压。分片流式落盘+sha256+magic 校验。
"""
import ctypes
import hashlib
import json
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import threading
import time
import uuid
import zipfile
from collections import deque
from pathlib import Path

from flask import Blueprint, request, jsonify, Response

bp = Blueprint("probe_center", __name__)
CTX = {}
STOP = threading.Event()

PROBES = {}          # id -> row dict（内存态，落盘在 probes 表）
QUEUES = {}          # id -> queue.Queue（中心→探针命令）
HUBS = {}            # id -> PHub（采样流扇入 UI）
DETAIL_WAIT = {}     # req_id -> [Event, result]
DAY_CAP = 60 * 1024 ** 3
SESSION_DAYS = 7
# 分片粒度：探针攒够这么久、或这么多字节，中心才让它回传一片。
# 一片在中心就是一条 task 记录 + 一次 tshark 解析；按 30 秒切会让 task 表一天涨上千条，
# 多台探针时中心会先被这些碎片拖住。两个阈值可用环境变量调小（排障时想看快一点）。
SHARD_SEC = float(os.environ.get("TP_SHARD_SEC", "300"))
SHARD_MB = float(os.environ.get("TP_SHARD_MB", "32"))


def _st():
    return CTX["storage"]()


def _log(m):
    CTX["log"](m)


class PHub:
    def __init__(self):
        self.mu = threading.Lock()
        self.clients = set()
        self.ring = deque(maxlen=2000)
        self.next_id = 0

    def add(self):
        q = queue.Queue(maxsize=256)
        with self.mu:
            self.clients.add(q)
        return q

    def remove(self, q):
        with self.mu:
            self.clients.discard(q)

    def send(self, event, data):
        with self.mu:
            self.next_id += 1
            msg = f"id: {self.next_id}\nevent: {event}\ndata: {data}\n\n"
            self.ring.append((self.next_id, msg))
            for q in self.clients:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass

    def catchup(self, last_id):
        with self.mu:
            return [m for i, m in self.ring if i > last_id]


def _hub(pid):
    if pid not in HUBS:
        HUBS[pid] = PHub()
    return HUBS[pid]


def _auth(pid, token):
    row = PROBES.get(pid)
    if not row or not token:
        return None
    if hashlib.sha256(token.encode()).hexdigest() != row["token_hash"]:
        return None
    return row


def _migrate():
    conn = _st().conn
    conn.execute("""CREATE TABLE IF NOT EXISTS probes(
        id TEXT PRIMARY KEY, name TEXT, token_hash TEXT, iface TEXT, version TEXT,
        last_seen REAL, clock_offset REAL, ring_mb INT, status TEXT,
        cover_first REAL, cover_last REAL, last_ingested REAL,
        day_bytes INT DEFAULT 0, day_key TEXT, counters TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS session_rollup(
        probe_id TEXT, hour TEXT, cnt INT, up_bytes INT, down_bytes INT)""")
    try:
        conn.execute("ALTER TABLE probes ADD COLUMN token TEXT")   # 令牌原文, 供配置窗口再次显示
    except Exception:
        pass
    for col, typ in (("ifaces", "TEXT"), ("ifaces_err", "TEXT"), ("os", "TEXT"), ("capture", "TEXT"),
                     ("pull_at", "REAL"), ("pull_bytes", "INTEGER")):
        try:
            conn.execute(f"ALTER TABLE probes ADD COLUMN {col} {typ}")   # 网卡清单 / 系统 / 抓包状态 / 上次拉分片的时机
        except Exception:
            pass
    for t in ("tasks", "http_sessions", "findings"):
        try:
            conn.execute(f"ALTER TABLE {t} ADD COLUMN probe_id TEXT")
        except Exception:
            pass
    conn.commit()
    for r in conn.execute("SELECT * FROM probes").fetchall():
        PROBES[r["id"]] = _defaults(dict(r))
        QUEUES[r["id"]] = queue.Queue()


COLUMNS = ("id", "name", "token_hash", "token", "iface", "version", "last_seen", "clock_offset",
           "ring_mb", "status", "cover_first", "cover_last", "last_ingested", "day_bytes",
           "day_key", "counters", "ifaces", "ifaces_err", "os", "capture", "pull_at", "pull_bytes")


def _defaults(row):
    """补齐缺的字段, 让内存里的新行和库里读出的旧行形状一致"""
    row.setdefault("token", None)
    for c in COLUMNS:
        row.setdefault(c, None)
    return row


def _save_probe(row):
    conn = _st().conn
    # 令牌只在 INSERT 时写入; 更新其他字段时不覆盖
    _defaults(row)
    cols = ", ".join(COLUMNS)
    marks = ", ".join(":" + c for c in COLUMNS)
    upd = ", ".join(c + "=:" + c for c in COLUMNS if c not in ("id", "token"))
    conn.execute(f"""INSERT INTO probes({cols}) VALUES({marks})
        ON CONFLICT(id) DO UPDATE SET {upd}""", row)
    conn.commit()


def _capture_text(row):
    """把探针报的抓包状态整理成一句给人看的话"""
    try:
        c = json.loads(row.get("capture") or "{}")
    except (TypeError, ValueError):
        c = {}
    kind, msg, iface = c.get("kind") or "", c.get("msg") or "", c.get("iface") or ""
    if kind == "running":
        return "抓包中 · " + iface
    if kind == "starting":
        return "启动中 · " + iface
    if kind == "error":
        return "抓包出错：" + msg
    chosen = str(row.get("iface") or "").strip()
    if chosen and chosen != iface:
        return "已选 " + chosen + "，等待探针开始抓包"
    if iface:
        return "未抓包 · " + iface
    return "未抓包（未选网卡）"


# ---------- 探针侧路由（全部探针主动发起） ----------

def _counters_bytes(row):
    """探针心跳里的累计抓包字节（上行+下行），用来估算这一片攒了多大"""
    try:
        c = json.loads(row.get("counters") or "{}")
        return int(c.get("up") or 0) + int(c.get("down") or 0)
    except (TypeError, ValueError):
        return 0


def _pull_due(row, now=None):
    """该不该让探针回传一片。三条任一满足：攒够 SHARD_SEC、攒够 SHARD_MB、探针重启过。
    探针重启后 counters 从 0 重来，比上次记的小，这时也要立刻收一次，免得旧数据留在环形缓冲里。"""
    now = time.time() if now is None else now
    last = float(row.get("pull_at") or 0)
    if not last:
        return True                       # 没拉过：先拉一次，探针没数据会直接跳过
    if now - last >= SHARD_SEC:
        return True
    cur = _counters_bytes(row)
    prev = int(row.get("pull_bytes") or 0)
    if cur + 1 < prev:
        return True
    return (cur - prev) >= SHARD_MB * 1048576


@bp.post("/api/probe/register")
def register():
    d = request.get_json(silent=True) or {}
    pid, token = d.get("id") or "", d.get("token") or ""
    now = time.time()
    row = PROBES.get(pid)
    if row:
        if hashlib.sha256(token.encode()).hexdigest() != row["token_hash"]:
            return jsonify(code=1, msg="token 不匹配")
    else:
        if pid:
            return jsonify(code=1, msg="未知探针 id，请在中心重新生成安装配置")
        # 不带 id 的自助注册只对本机开放: 其他电脑必须先在中心的配置窗口里拿到令牌
        if request.remote_addr not in ("127.0.0.1", "::1"):
            return jsonify(code=1, msg="请先在中心新建探针"), 403
        pid = f"probe_{int(now * 1000)}"
        token = secrets.token_hex(16)
        row = {"id": pid, "token_hash": hashlib.sha256(token.encode()).hexdigest(),
               "last_ingested": now, "day_bytes": 0, "day_key": time.strftime("%Y-%m-%d")}
        PROBES[pid] = row
        QUEUES[pid] = queue.Queue()
    # 抓哪块网卡由中心决定。probe.json 里填的网卡只算「预选」: 中心还没为它选过时才采用
    pre = str(d.get("iface") or "").strip()[:500]
    chosen = str(row.get("iface") or "").strip()
    if pre and not chosen:
        chosen = pre
    row.update({"name": (row.get("name") if row.get("name") and row.get("name") != pid
                         else d.get("name")) or pid,
                "iface": chosen,
                "version": d.get("version") or "", "ring_mb": d.get("ring_mb") or 0,
                "last_seen": now, "clock_offset": now - float(d.get("clock") or now),
                "status": "online", "cover_first": 0, "cover_last": 0,
                "counters": "{}", "os": str(d.get("os") or "")[:20],
                "pull_at": now, "pull_bytes": 0,   # 刚回连：从这一刻起按分片粒度攒
                "token_hash": row.get("token_hash") or hashlib.sha256(token.encode()).hexdigest()})
    _save_probe(row)
    _log(f"[probe] 回连 {pid} {row['name']} 系统={row['os'] or '?'} 网卡={chosen or '待中心选择'}")
    # iface: 中心为这个探针选定的网卡, 空表示先不抓包 (等中心在网卡清单里选)
    return jsonify(code=0, id=pid, token=token, clock_offset=row["clock_offset"], iface=chosen)


@bp.post("/api/probe/hb")
def hb():
    d = request.get_json(silent=True) or {}
    row = _auth(d.get("id"), d.get("token"))
    if not row:
        return jsonify(code=1, msg="auth"), 403
    now = time.time()
    row.update({"last_seen": now, "status": "online",
                "cover_first": d.get("cover_first") or 0, "cover_last": d.get("cover_last") or 0,
                "clock_offset": now - float(d.get("clock") or now),
                "counters": json.dumps(d.get("counters") or {}), "version": d.get("version") or row["version"]})
    # 网卡清单 + 抓包状态 (新版探针 1.1 起随心跳上报; 旧版探针不带这些字段, 保持原值)
    if d.get("ifaces") is not None:
        try:
            row["ifaces"] = json.dumps(d.get("ifaces"), ensure_ascii=False)
        except (TypeError, ValueError):
            pass
    if "ifaces_err" in d:
        row["ifaces_err"] = str(d.get("ifaces_err") or "")[:300]
    if d.get("os"):
        row["os"] = str(d.get("os"))[:20]
    if "capture" in d:
        row["capture"] = json.dumps({"kind": str(d.get("capture") or "")[:20],
                                     "msg": str(d.get("capture_msg") or "")[:300],
                                     "iface": str(d.get("iface") or "")[:500]}, ensure_ascii=False)
    _save_probe(row)
    return jsonify(code=0)


@bp.get("/api/probe/poll")
def poll():
    row = _auth(request.args.get("id"), request.args.get("token"))
    if not row:
        return jsonify(code=1, msg="auth"), 403
    q = QUEUES.setdefault(row["id"], queue.Queue())
    try:
        cmd = q.get(timeout=25)
    except queue.Empty:
        cmd = {"cmd": "none"}
    return jsonify(cmd)


@bp.post("/api/probe/shard")
def shard():
    row = _auth(request.args.get("id"), request.args.get("token"))
    if not row:
        return jsonify(code=1, msg="auth"), 403
    pid = row["id"]
    sha_expect = request.args.get("sha") or ""
    first = float(request.args.get("first") or 0)
    last = float(request.args.get("last") or 0)
    pdir = CTX["data"] / "probes" / pid
    pdir.mkdir(parents=True, exist_ok=True)
    tmp = pdir / f".incoming_{uuid.uuid4().hex}.pcap"
    h = hashlib.sha256()
    size = 0
    try:
        with open(tmp, "wb") as f:
            while True:
                chunk = request.stream.read(1024 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                size += len(chunk)
        if h.hexdigest() != sha_expect:
            tmp.unlink(missing_ok=True)
            return jsonify(code=1, msg="sha256 校验失败")
        with open(tmp, "rb") as f:
            hdr = f.read(4)
        if hdr not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            tmp.unlink(missing_ok=True)
            return jsonify(code=1, msg="pcap magic 校验失败")
        dst = pdir / f"shard_{int(time.time() * 1000)}.pcap"
        tmp.rename(dst)
    except Exception as e:
        tmp.unlink(missing_ok=True)
        return jsonify(code=1, msg=str(e)), 500
    today = time.strftime("%Y-%m-%d")
    if row.get("day_key") != today:
        row["day_key"], row["day_bytes"] = today, 0
    row["day_bytes"] = (row.get("day_bytes") or 0) + size
    row["last_ingested"] = last
    row["cover_first"], row["cover_last"] = first, last
    _save_probe(row)
    threading.Thread(target=_ingest_parse, args=(pid, dst, first, last), daemon=True).start()
    return jsonify(code=0, ingested_to=last)


def _ingest_parse(pid, path, first, last):
    try:
        tid = f"pb_{pid}_{int(time.time() * 1000)}"
        name = f"探针 {pid} {time.strftime('%H:%M:%S')}"
        tid, sessions, _el, pkts_n = CTX["parse"](path, tid, name)
        st = _st()
        st.finish_task(tid, sessions, status="detecting", packet_count=pkts_n)
        CTX["detect"](tid)
        CTX["sync"](tid)
        st.finish_task(tid, sessions, status="done")
        conn = st.conn
        for t in ("tasks", "http_sessions", "findings"):
            conn.execute(f"UPDATE {t} SET probe_id=? WHERE {'id' if t == 'tasks' else 'task_id'}=?", (pid, tid))
        conn.commit()
        CTX["alerts"](tid)
    except Exception as e:
        _log(f"[probe-ingest] {pid} {e}")


@bp.post("/api/probe/stream")
def stream():
    d = request.get_json(silent=True) or {}
    row = _auth(d.get("id"), d.get("token"))
    if not row:
        return jsonify(code=1, msg="auth"), 403
    hub = _hub(row["id"])
    for line in (d.get("lines") or []):
        hub.send("pkt", str(line).replace("\n", " "))
    return jsonify(code=0)


@bp.post("/api/probe/detail_resp")
def detail_resp():
    d = request.get_json(silent=True) or {}
    row = _auth(d.get("id"), d.get("token"))
    if not row:
        return jsonify(code=1, msg="auth"), 403
    w = DETAIL_WAIT.get(d.get("req_id"))
    if w:
        w[1] = d
        w[0].set()
    return jsonify(code=0)


# ---------- 中心 UI 路由 ----------

@bp.get("/api/probes")
def probes_list():
    now = time.time()
    out = []
    for r in PROBES.values():
        d = dict(r)
        d.pop("token_hash", None)
        d.pop("token", None)     # 令牌原文只经「配置」窗口的 install 接口取, 不随列表广播
        d["online"] = (now - (r.get("last_seen") or 0)) < 15
        d["gap"] = bool(r.get("cover_first") and r.get("last_ingested")
                        and r["cover_first"] > r["last_ingested"] + 1)
        try:
            d["counters"] = json.loads(r.get("counters") or "{}")
        except Exception:
            d["counters"] = {}
        try:
            d["ifaces"] = json.loads(r.get("ifaces") or "null") or []
        except (TypeError, ValueError):
            d["ifaces"] = []
        d["ifaces_err"] = r.get("ifaces_err") or ""
        try:
            d["capture"] = json.loads(r.get("capture") or "{}")
        except (TypeError, ValueError):
            d["capture"] = {}
        d["capture_text"] = _capture_text(r)
        out.append(d)
    return jsonify(code=0, data=out)


@bp.post("/api/probes/create")
def probes_create():
    d = request.get_json(silent=True) or {}
    pid = f"probe_{int(time.time() * 1000)}"
    while pid in PROBES:   # 同一毫秒内连建两个探针时编号会撞，撞了就加一段随机尾
        pid = f"probe_{int(time.time() * 1000)}_{secrets.token_hex(3)}"
    token = secrets.token_hex(16)
    row = {"id": pid, "name": d.get("name") or pid,
           "token_hash": hashlib.sha256(token.encode()).hexdigest(), "token": token,
           "iface": "", "version": "", "last_seen": 0, "clock_offset": 0, "ring_mb": 0,
           "status": "待上线", "cover_first": 0, "cover_last": 0,
           "last_ingested": time.time(), "day_bytes": 0, "day_key": time.strftime("%Y-%m-%d"),
           "counters": "{}"}
    PROBES[pid] = row
    QUEUES[pid] = queue.Queue()
    _save_probe(row)
    return jsonify(code=0, data={"id": pid, "token": token,
                                 "center": request.host_url.rstrip("/")})


@bp.post("/api/probes/<pid>/delete")
def probes_delete(pid):
    PROBES.pop(pid, None)
    QUEUES.pop(pid, None)
    conn = _st().conn
    conn.execute("DELETE FROM probes WHERE id=?", (pid,))
    conn.commit()
    return jsonify(code=0)


@bp.post("/api/probes/<pid>/config")
def probes_config(pid):
    """中心为探针选定抓包网卡。探针在线则立即下发并开始抓包; 离线则先记下, 探针下次回连时按它抓。
    iface 传空串 = 停止抓包。"""
    d = request.get_json(silent=True) or {}
    row = PROBES.get(pid)
    if not row:
        return jsonify(code=1, msg="未知探针"), 404
    iface = str(d.get("iface") or "").strip()
    if len(iface) > 500 or any(ord(ch) < 32 for ch in iface):
        return jsonify(code=1, msg="网卡名不合法")
    if iface:
        # 网卡清单里没有这个名字时仍允许下发 (可手填), 但提示出来
        try:
            names = [str(i.get("name")) for i in (json.loads(row.get("ifaces") or "[]") or [])]
        except (TypeError, ValueError, AttributeError):
            names = []
        if names and iface not in names:
            return jsonify(code=1, msg="网卡 %s 不在该探针上报的清单里，请从清单中选择" % iface)
    row["iface"] = iface
    if not iface:
        row["capture"] = json.dumps({"kind": "stopped", "msg": "", "iface": ""})
    online = pid in QUEUES and (time.time() - (row.get("last_seen") or 0)) < 15
    if online:
        # 先让探针把手里这截数据传走，再换网卡/停抓：新会话会清掉环形缓冲，顺序反了就丢最后一截
        row["pull_at"] = time.time()
        row["pull_bytes"] = _counters_bytes(row)
        QUEUES[pid].put({"cmd": "pull", "since": row.get("last_ingested") or 0})
        QUEUES[pid].put({"cmd": "config", "iface": iface})
    _save_probe(row)
    _log(f"[probe] {pid} 设抓包网卡: {iface or '(停止抓包)'} {'已下发' if online else '探针离线, 回连后生效'}")
    return jsonify(code=0, data={"online": online, "iface": iface})


# ---------- 配置窗口: 取配置 / 重发令牌 / 导出探针文件夹 ----------

# 探针主动出站时访问的六个接口 (均校验令牌); 其他接口只允许中心本机访问
PROBE_PATHS = frozenset(("/api/probe/register", "/api/probe/hb", "/api/probe/poll",
                         "/api/probe/shard", "/api/probe/stream", "/api/probe/detail_resp"))


class RemoteProbeOnly:
    """中心监听所有网卡后, 其他电脑只能访问探针接口, 网页界面和管理接口仍限本机。"""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        local = environ.get("REMOTE_ADDR", "") in ("127.0.0.1", "::1")
        if not local and environ.get("PATH_INFO", "") not in PROBE_PATHS:
            start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8")])
            return [b"forbidden: probe endpoints only"]
        return self.app(environ, start_response)


def lan_ips():
    """中心机的 IPv4 地址, 第一个是最可能用来连其他机器的那个"""
    out = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))          # 不真正发包, 只让系统选默认出口网卡
        out.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in out:
                out.append(ip)
    except OSError:
        pass
    return out


def desktop_dir():
    buf = ctypes.create_unicode_buffer(260)
    # CSIDL_DESKTOP (0x10): 取真实的桌面目录 (可能被重定向到别的盘)
    if ctypes.windll.shell32.SHGetFolderPathW(0, 0x10, 0, 0, buf) == 0 and buf.value:
        return buf.value
    return os.path.join(os.path.expanduser("~"), "Desktop")


def deploy_zip():
    z = os.environ.get("TP_PROBE_ZIP")
    if z and os.path.isfile(z):
        return z
    cand = Path(__file__).resolve().parents[2] / "探针部署包.zip"   # 便携版根目录
    return str(cand) if cand.is_file() else ""


def probe_linux_bin():
    """Linux 版探针程序 (中心机编译好的静态二进制), 放在 app\\realtime\\ 下"""
    p = os.environ.get("TP_PROBE_LINUX")
    if p and os.path.isfile(p):
        return p
    cand = Path(__file__).resolve().parents[1] / "realtime" / "tshark-live-linux-amd64"
    return str(cand) if cand.is_file() else ""


def _safe_name(s):
    return re.sub(r'[\\/:*?"<>|\r\n]+', "_", str(s or "")).strip(" .") or "probe"


@bp.get("/api/probes/<pid>/install")
def probe_install(pid):
    row = PROBES.get(pid)
    if not row:
        return jsonify(code=1, msg="未知探针"), 404
    ips = lan_ips()
    host = request.host
    base = "http://%s" % (ips[0] + host[host.find(":"):] if ips else host)
    cfg = {"mode": "probe", "center": base, "probe_id": pid,
           "token": row.get("token") or "", "iface": row.get("iface") or "",
           "ring_mb": int(row.get("ring_mb") or 10240), "ring_files": 10, "sample_rate": 50}
    try:
        ifaces = json.loads(row.get("ifaces") or "null") or []
    except (TypeError, ValueError):
        ifaces = []
    return jsonify(code=0, data={
        "cfg": cfg, "ips": ips, "has_token": bool(row.get("token")), "name": row.get("name") or pid,
        "default_dir": os.path.join(desktop_dir(), "TrafficPro探针", _safe_name(row.get("name") or pid)),
        "zip_found": bool(deploy_zip()), "linux_found": bool(probe_linux_bin()),
        "os": row.get("os") or "", "ifaces": ifaces, "ifaces_err": row.get("ifaces_err") or "",
        "capture_text": _capture_text(row),
        "online": (time.time() - (row.get("last_seen") or 0)) < 15 and row.get("status") != "待上线"})


@bp.post("/api/probes/<pid>/token")
def probe_token(pid):
    """重新生成令牌: 之前导出的 probe.json 立即失效, 需重新导出"""
    row = PROBES.get(pid)
    if not row:
        return jsonify(code=1, msg="未知探针"), 404
    row["token"] = secrets.token_hex(16)
    row["token_hash"] = hashlib.sha256(row["token"].encode()).hexdigest()
    conn = _st().conn
    conn.execute("UPDATE probes SET token=?, token_hash=? WHERE id=?", (row["token"], row["token_hash"], pid))
    conn.commit()
    return jsonify(code=0, data={"token": row["token"]})


LINUX_README = """TrafficPro 探针 · Linux 版 使用说明
==================================

本文件夹内容：tshark-live（探针程序，x86-64 静态编译，不依赖系统库）、probe.json（回连中心的配置）、
              start.sh（前台启动）、tshark-probe.service（开机自启模板）。

启动顺序：探针先回连中心 → 上报本机网卡清单 → 在中心窗口的「探针管理」里选定网卡后才开始抓包。
所以这里不用填网卡名。

第 1 步 · 装 tshark（探针靠它抓包）
  Debian / Ubuntu:   sudo apt install -y tshark
  CentOS / RHEL:     sudo yum install -y wireshark-cli
  装完执行 tshark -D 能列出网卡即说明可用。

第 2 步 · 放到目标机并启动
  整个文件夹拷到目标机，例如放到 /opt/tshark-probe/
  加执行权限:   chmod +x tshark-live start.sh
  前台运行:     sudo ./start.sh          （看到「探针已回连中心」即成功；Ctrl+C 停止）
  抓包需要 root 权限。想让普通账号运行: sudo usermod -aG wireshark 该账号 ，重新登录后即可不用 sudo。

第 3 步 · 在中心选网卡
  回中心窗口 → 实时页 → 探针管理：该探针变为在线，并列出它上报的网卡（名称、状态、IP）。
  列表里只有本机真实网卡，外加 any（抓全部网卡）；tshark 的 nflog、dbus 之类的抓包后端不会混进来。
  在该行的网卡下拉框选一块网卡 → 点「开始」，探针即开始抓包并回传。

开机自启（可选）
  sudo cp tshark-probe.service /etc/systemd/system/
  sudo systemctl enable --now tshark-probe
  （service 文件里的路径是 /opt/tshark-probe，放在别处要改文件里的两处路径）
  查看运行情况: journalctl -u tshark-probe -f

常见问题
  · 一直不在线：检查 probe.json 里 center 的地址端口、防火墙放行中心端口；tshark -D 是否报权限错误。
  · 换中心：改 probe.json 的 center 后重启探针。
  · 抓包进程被杀、网卡掉线：探针会自动重起抓包（2 秒起退避到 30 秒，连续 5 次起不来才停），不用人工干预。
  · 日志：前台运行时直接打印在终端；systemd 方式用 journalctl 查看。
"""

LINUX_START_SH = """#!/bin/sh
# 前台启动 TrafficPro 探针; Ctrl+C 停止
cd "$(dirname "$0")" || exit 1
exec ./tshark-live
"""

LINUX_SERVICE = """[Unit]
Description=TrafficPro probe (tshark-live)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/tshark-probe
ExecStart=/opt/tshark-probe/tshark-live
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def _export_linux(dest, cfg):
    """写出 Linux 探针文件夹: 探针程序 + probe.json + 启动脚本 + 开机自启模板 + 说明。
    Linux 版不随包带 tshark (目标机用系统包管理器安装), 所以不需要部署包 zip。"""
    src = probe_linux_bin()
    if not src:
        raise OSError("未找到 Linux 探针程序 (应在 app\\realtime\\tshark-live-linux-amd64)")
    os.makedirs(dest, exist_ok=True)
    shutil.copyfile(src, os.path.join(dest, "tshark-live"))
    with open(os.path.join(dest, "probe.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    for name, text in (("start.sh", LINUX_START_SH), ("tshark-probe.service", LINUX_SERVICE),
                       ("说明.txt", LINUX_README)):
        with open(os.path.join(dest, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    # Windows 文件系统不保存 Linux 的执行位, 拷到 Linux 后按说明 chmod +x
    return os.path.join(dest, "start.sh")


@bp.post("/api/probes/<pid>/export")
def probe_export(pid):
    """把部署包解压到「目录\探针名\」, 再写入配置好的 probe.json (含 tshark 的 lib); platform=linux 时改为写出 Linux 版探针文件夹"""
    row = PROBES.get(pid)
    if not row:
        return jsonify(code=1, msg="未知探针"), 404
    d = request.get_json(silent=True) or {}
    cfg = d.get("cfg") or {}
    platform = str(d.get("platform") or "windows").lower()
    if platform not in ("windows", "linux"):
        return jsonify(code=1, msg="未知的目标系统: %s" % platform)
    root = str(d.get("dir") or "").strip().strip('"')
    if not os.path.isabs(root):
        return jsonify(code=1, msg="导出目录要填完整路径 (如 D:\\探针)")
    for k in ("center", "probe_id", "token"):
        if not str(cfg.get(k) or "").strip():
            return jsonify(code=1, msg="配置里的 %s 不能为空" % k)
    if cfg.get("probe_id") != pid:
        return jsonify(code=1, msg="配置里的 probe_id 与探针不一致")
    cfg["iface"] = str(cfg.get("iface") or "").strip()
    dest = os.path.join(root, _safe_name(row.get("name") or pid))
    if platform == "linux":
        try:
            entry = _export_linux(dest + "-linux", cfg)
        except OSError as e:
            return jsonify(code=1, msg="导出失败: %s" % e)
        _log(f"[probe] 导出 Linux 探针 {pid} → {dest}-linux")
        return jsonify(code=0, data={"path": dest + "-linux", "exe": entry, "platform": "linux"})
    zp = deploy_zip()
    if not zp:
        return jsonify(code=1, msg="未找到 探针部署包.zip (应与 启动.bat 同目录)")
    try:
        os.makedirs(dest, exist_ok=True)
        with zipfile.ZipFile(zp) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                if not info.flag_bits & 0x800:            # 文件名不是 UTF-8 时按 GBK 还原
                    try:
                        name = name.encode("cp437").decode("gbk")
                    except (UnicodeEncodeError, UnicodeDecodeError):
                        pass
                parts = [p for p in name.split("/") if p not in ("", ".", "..")]
                if not parts or ":" in parts[0]:
                    continue                              # 不解出目录之外的路径
                target = os.path.join(dest, *parts)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        with open(os.path.join(dest, "probe.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except (OSError, zipfile.BadZipFile) as e:
        return jsonify(code=1, msg="导出失败: %s" % e)
    _log(f"[probe] 导出探针 {pid} → {dest}")
    return jsonify(code=0, data={"path": dest, "exe": os.path.join(dest, "tshark-live.exe"),
                                 "platform": "windows"})


@bp.post("/api/local/open")
def local_open():
    """在资源管理器里打开中心机上的文件夹 (界面只在本机可开, 所以不需要额外限制)"""
    p = str((request.get_json(silent=True) or {}).get("path") or "")
    if not os.path.isabs(p) or not os.path.isdir(p):
        return jsonify(code=1, msg="文件夹不存在")
    os.startfile(p)
    return jsonify(code=0)


@bp.get("/api/probe/<pid>/stats")
def probe_stats(pid):
    r = PROBES.get(pid)
    if not r:
        return jsonify(code=1, msg="未知探针"), 404
    now = time.time()
    return jsonify(code=0, data={
        "online": (now - (r.get("last_seen") or 0)) < 15,
        "cover_first": r.get("cover_first"), "cover_last": r.get("cover_last"),
        "last_ingested": r.get("last_ingested"),
        "gap": bool(r.get("cover_first") and r.get("last_ingested")
                    and r["cover_first"] > r["last_ingested"] + 1),
        "counters": json.loads(r.get("counters") or "{}"),
        "day_bytes": r.get("day_bytes") or 0})


@bp.get("/api/probe/<pid>/sse")
def probe_sse(pid):
    hub = _hub(pid)
    lid = request.headers.get("Last-Event-ID")   # 请求上下文在生成器执行前已结束，须先取

    def gen():
        q = hub.add()
        try:
            yield ": connected\n\n"
            if lid:
                try:
                    for m in hub.catchup(int(lid)):
                        yield m
                except ValueError:
                    pass
            while not STOP.is_set():
                try:
                    yield q.get(timeout=15)
                except queue.Empty:
                    yield ": hb\n\n"
        finally:
            hub.remove(q)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@bp.get("/api/probe/<pid>/detail")
def probe_detail(pid):
    t = float(request.args.get("t") or 0)
    if pid not in QUEUES or t <= 0:
        return jsonify(code=1, msg="探针离线或缺少时间戳")
    req_id = uuid.uuid4().hex
    ev = threading.Event()
    DETAIL_WAIT[req_id] = [ev, None]
    QUEUES[pid].put({"cmd": "detail", "epoch": t, "req_id": req_id})
    ok = ev.wait(35)
    res = DETAIL_WAIT.pop(req_id, [None, None])[1]
    if not ok or not res:
        return jsonify(code=1, msg="探针详情超时（可能离线）")
    if res.get("error"):
        return jsonify(code=1, msg=res["error"])
    return jsonify(code=0, data=res.get("raw"))


# ---------- 后台线程：拉节奏 + 保留策略 ----------

def _pull_tick(now=None):
    """走一遍所有探针，够粒度的下发 pull。单独拎出来便于测试。"""
    now = time.time() if now is None else now
    for pid, r in list(PROBES.items()):
        if (now - (r.get("last_seen") or 0)) >= 15 or pid not in QUEUES:
            continue
        if not _pull_due(r, now):
            continue
        r["pull_at"] = now
        r["pull_bytes"] = _counters_bytes(r)
        _save_probe(r)
        QUEUES[pid].put({"cmd": "pull", "since": r.get("last_ingested") or 0})


def _pull_loop():
    """按分片粒度下发 pull：每 5 秒看一次，够时间或够字节才让探针回传一片。
    以前固定 30 秒拉一次，一片就是一条 task，一天上千条；现在默认 5 分钟或 32MB 一片。"""
    while not STOP.wait(5):
        _pull_tick()


def _retention_loop():
    while not STOP.wait(3600):
        _retention_once()


def _retention_once():
    today = time.strftime("%Y-%m-%d")
    proot = CTX["data"] / "probes"
    if proot.is_dir():
        for pdir in proot.iterdir():
            if not pdir.is_dir():
                continue
            shards = sorted(pdir.glob("shard_*.pcap"), key=lambda p: p.stat().st_mtime)
            day_total = 0
            for p in shards:
                if time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime)) != today:
                    p.unlink(missing_ok=True)   # 留当天：日切清昨日
                else:
                    day_total += p.stat().st_size
            for p in shards:   # 每探针当天上限：触顶滚删最早
                if day_total <= DAY_CAP:
                    break
                if p.exists() and time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime)) == today:
                    day_total -= p.stat().st_size
                    p.unlink(missing_ok=True)
    cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - SESSION_DAYS * 86400))
    conn = _st().conn
    try:
        conn.execute("""INSERT INTO session_rollup(probe_id,hour,cnt,up_bytes,down_bytes)
            SELECT probe_id, substr(request_time,1,13), COUNT(*),
                   SUM(req_body_size), SUM(resp_body_size)
            FROM http_sessions WHERE request_time < ? GROUP BY 1,2""", (cutoff,))
        conn.execute("DELETE FROM http_sessions WHERE request_time < ?", (cutoff,))
        conn.commit()
    except Exception as e:
        _log(f"[probe-retention] {e}")


# ---------- 数据维护：清日志 / 清旧分片 / 清旧任务 / 压缩数据库 ----------

def _file_bytes(paths):
    total = 0
    for p in paths:
        try:
            total += p.stat().st_size
        except OSError:
            pass
    return total


def _shard_files():
    root = CTX["data"] / "probes"
    return list(root.glob("*/shard_*.pcap")) if root.is_dir() else []


def _count(table, where="", args=()):
    """表可能还没建（老库 / 测试环境），查不到就当 0"""
    try:
        return _st().conn.execute(f"SELECT COUNT(*) FROM {table} {where}", args).fetchone()[0]
    except Exception:
        return 0


@bp.get("/api/maint/status")
def maint_status():
    data = CTX["data"]
    shards = _shard_files()
    return jsonify(code=0, data={
        "log_bytes": _file_bytes([data / "web.log"]),
        "shard_bytes": _file_bytes(shards),
        "shard_count": len(shards),
        "db_bytes": _file_bytes([data / "trafficpro.db", data / "trafficpro.db-wal",
                                 data / "trafficpro.db-shm"]),
        "tasks": _count("tasks"), "sessions": _count("http_sessions"), "findings": _count("findings")})


@bp.post("/api/maint/clean")
def maint_clean():
    """按范围清理，返回释放字节与各项计数。

    logs=true            清空 data/web.log
    shards_days=N        删 N 天前的探针分片；0 = 全部（正被解析占用的会跳过并计入 skipped）
    tasks_days=N         删 N 天前的任务，连带它的会话 / 告警 / 上传的 pcap；0 = 全部
    vacuum=true          清理后压缩数据库，真正回收磁盘（库大时较慢）
    """
    d = request.get_json(silent=True) or {}
    data = CTX["data"]
    out = {"freed": 0, "logs": 0, "shards": 0, "tasks": 0, "sessions": 0, "skipped": 0, "vacuum": False}

    if d.get("logs"):
        p = data / "web.log"
        if p.is_file():
            try:
                size = p.stat().st_size
                p.write_text("", encoding="utf-8")
                out["freed"] += size
                out["logs"] = 1
            except OSError:
                out["skipped"] += 1

    if d.get("shards_days") is not None:
        cutoff = time.time() - float(d.get("shards_days") or 0) * 86400
        for f in _shard_files():
            try:
                if f.stat().st_mtime < cutoff:
                    size = f.stat().st_size
                    f.unlink()
                    out["shards"] += 1
                    out["freed"] += size
            except FileNotFoundError:
                pass
            except OSError:
                out["skipped"] += 1   # Windows 上正被 tshark 读的分片删不掉

    if d.get("tasks_days") is not None:
        cutoff = time.strftime("%Y-%m-%d %H:%M:%S",
                               time.localtime(time.time() - float(d.get("tasks_days") or 0) * 86400))
        conn = _st().conn
        try:
            rows = conn.execute("SELECT id, pcap_path FROM tasks WHERE created_at < ?", (cutoff,)).fetchall()
        except Exception:
            rows = []
        ids = [(r[0],) for r in rows]
        if ids:
            out["sessions"] = sum(_count("http_sessions", "WHERE task_id=?", (r[0],)) for r in rows)
            for table in ("alerts", "findings", "http_sessions", "tasks"):
                try:
                    conn.executemany(f"DELETE FROM {table} WHERE {'id' if table == 'tasks' else 'task_id'}=?",
                                     ids)
                except Exception as e:
                    _log(f"[maint] 删 {table} 出错: {e}")
            conn.commit()
            out["tasks"] = len(ids)
            for r in rows:      # 任务上传的 pcap 一起删，避免只删库不删盘
                p = Path(str(r[1] or ""))
                try:
                    if str(p).startswith(str(data)) and p.is_file():
                        out["freed"] += p.stat().st_size
                        p.unlink()
                except OSError:
                    out["skipped"] += 1

    if d.get("vacuum"):
        # 用独立连接压：应用自己的连接常带着读事务，VACUUM 会报 database is locked。
        # 先 checkpoint 把 WAL 合回主库，再 VACUUM，最后把前后大小报给界面。
        dbp = data / "trafficpro.db"
        before = _file_bytes([dbp, data / "trafficpro.db-wal", data / "trafficpro.db-shm"])
        if not dbp.is_file():
            out["vacuum_error"] = "数据库文件还不存在"
        else:
            vc = None
            try:
                vc = sqlite3.connect(str(dbp), timeout=30, isolation_level=None)
                vc.execute("PRAGMA busy_timeout=30000")
                vc.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                vc.execute("VACUUM")
                out["vacuum"] = True
            except Exception as e:
                out["vacuum_error"] = str(e)[:200]
                _log(f"[maint] VACUUM 失败: {e}")
            finally:
                if vc is not None:
                    vc.close()
        after = _file_bytes([dbp, data / "trafficpro.db-wal", data / "trafficpro.db-shm"])
        out["db_before"], out["db_after"] = before, after   # 单独报，别和 freed 重复算

    if out["logs"] or out["shards"] or out["tasks"]:
        _log(f"[maint] 清理: 日志 {out['logs']} 个, 分片 {out['shards']} 个, 任务 {out['tasks']} 个, "
             f"会话 {out['sessions']} 条, 释放 {out['freed'] // 1048576}MB")
    return jsonify(code=0, data=out)


def init(app, ctx):
    CTX.update(ctx)
    _migrate()
    app.register_blueprint(bp)
    app.wsgi_app = RemoteProbeOnly(app.wsgi_app)
    threading.Thread(target=_pull_loop, daemon=True).start()
    threading.Thread(target=_retention_loop, daemon=True).start()
    _retention_once()


def stop():
    STOP.set()
