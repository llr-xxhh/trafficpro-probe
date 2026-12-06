# -*- coding: utf-8 -*-
"""数据包浏览器模块（全协议，Wireshark 式三视图的数据源）。

与 HTTP 会话体系互补：会话走数据库，包视图按帧号直接从 pcap 现读、不落库。

- list_packets(pcap, page, size, display_filter)   包列表（No/Time/源/目的/协议/长度/Info）
- packet_tree(pcap, frame_no)                      单包协议树（tshark -V 文本形态）
- packet_hex(pcap, frame_no)                       单包字节视图（tshark -x hex+ASCII）

过滤：display_filter 直接透传 tshark -Y 语法；坏过滤器会返回 error 提示。
防炸内存：单次最多物化 MAX_ROWS 行（超出截断并在结果里标记）。
"""
import csv
import io
import json
import os
import struct
import subprocess
import threading
import time
from collections import OrderedDict

from .tshark import find_tshark

MAX_ROWS = 50000

# ---- 大包预切分 ----
# 解析完成后把大 pcap 单遍切成小块（纯 Python，不依赖 editcap/capinfos），
# 包浏览器翻页/点包只跑小块，大包浏览从"整包重扫"变成"秒开"。
CHUNK_FRAMES = 10000          # 每块帧数
SPLIT_MIN_SIZE = 10 * 1024 * 1024   # 超过 10MB 才值得切

_SPLIT_LOCK = threading.Lock()

# 包列表缓存：同一 pcap+过滤条件的整份解析结果在进程内复用，翻页/树/hex 不再重跑 tshark。
# 键带 pcap mtime：文件被替换/重传时自然失效；LRU 上限防止内存膨胀。
_LIST_CACHE = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 4

# chunk 级缓存：键 (chunk路径, chunk mtime, 过滤器)，chunk 是只读产物所以天然稳定
_CHUNK_ROWS = OrderedDict()

# 与截图列一致的 7 列（IPv6/无 IP 的帧回退 eth 地址）
PACKET_FIELDS = [
    "frame.number", "frame.time_relative", "frame.time_epoch",
    "ip.src", "ipv6.src", "eth.src",
    "ip.dst", "ipv6.dst", "eth.dst",
    "_ws.col.protocol", "frame.len", "_ws.col.info",
]


_SEQ_OPT = "tcp.relative_sequence_numbers:FALSE"


# CREATE_NO_WINDOW: 阻止 tshark 控制台子进程弹出黑窗（pythonw 无窗口运行时必要）
_NO_WINDOW = subprocess.CREATE_NO_WINDOW


def _run(args, timeout=120):
    exe = find_tshark()
    cmd = [exe]
    # 关闭 TCP 相对序号：预切分小块里没有流的 SYN，tshark 会把块内首包当作序号基准，
    # 导致 Info 列 Seq/Ack 与整包口径不一致；统一用绝对序号保证分块/整包显示一致。
    cmd += ["-o", _SEQ_OPT]
    cmd += args
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=_NO_WINDOW)
    if p.returncode != 0 and b"relative_sequence_numbers" in p.stderr:
        # 老版本 tshark 不认识该偏好项：去掉重试
        p = subprocess.run([exe] + args, capture_output=True, timeout=timeout,
                           creationflags=_NO_WINDOW)
    return p


def _combine_src(cols):
    return cols.get("ip.src") or cols.get("ipv6.src") or cols.get("eth.src") or "-"


def _combine_dst(cols):
    return cols.get("ip.dst") or cols.get("ipv6.dst") or cols.get("eth.dst") or "-"


# ---------- 大包预切分（纯 Python 单遍切，pcap / pcapng 都支持） ----------

def _split_dir(pcap: str) -> str:
    return os.path.splitext(pcap)[0] + "_chunks"


def _index_path(pcap: str) -> str:
    return os.path.join(_split_dir(pcap), "index.json")


def _write_index(pcap: str, d: str, chunks: list, total: int, first_epoch, chunk_frames: int):
    for c in chunks:
        c["end"] = c["start"] + c["count"] - 1
    idx = {
        "version": 1,
        "pcap": os.path.abspath(pcap),
        "dir": os.path.abspath(d),
        "size": os.path.getsize(pcap),
        "mtime": os.path.getmtime(pcap),
        "total": total,
        "first_epoch": first_epoch or 0.0,
        "chunk_frames": chunk_frames,
        "chunks": chunks,
    }
    with open(_index_path(pcap), "w", encoding="utf-8") as f:
        json.dump(idx, f, ensure_ascii=False)
    return idx


def _split_pcap_classic(src, pcap: str, d: str, chunk_frames: int):
    ghdr = src.read(24)
    if len(ghdr) < 24:
        return None
    magic = ghdr[0:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    usec_div = 1e9 if magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1") else 1e6
    chunks, frames, first_epoch = [], 0, None
    w = None
    try:
        while True:
            rh = src.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig = struct.unpack(endian + "IIII", rh)
            data = src.read(incl_len)
            if len(data) < incl_len:
                break
            if frames % chunk_frames == 0:
                if w:
                    w.close()
                path = os.path.join(d, f"chunk_{len(chunks) + 1:04d}.pcap")
                w = open(path, "wb")
                w.write(ghdr)
                chunks.append({"file": os.path.basename(path), "start": frames + 1, "count": 0})
            w.write(rh)
            w.write(data)
            chunks[-1]["count"] += 1
            if first_epoch is None:
                first_epoch = float(ts_sec) + ts_sub / usec_div
            frames += 1
    finally:
        if w:
            w.close()
    if not chunks:
        return None
    return _write_index(pcap, d, chunks, frames, first_epoch, chunk_frames)


_PNG_SHB, _PNG_IDB, _PNG_EPB = 0x0A0D0D0A, 0x00000001, 0x00000006


def _split_pcapng(src, pcap: str, d: str, chunk_frames: int):
    first = src.read(12)
    if len(first) < 12:
        return None
    bom, = struct.unpack("<I", first[8:12])
    endian = "<" if bom == 0x1A2B3C4D else ">"
    src.seek(0)
    head = b""                     # SHB+IDB 作为每个 chunk 的头部
    chunks, frames, first_epoch = [], 0, None
    w = None
    try:
        while True:
            hdr = src.read(8)
            if len(hdr) < 8:
                break
            btype, blen = struct.unpack(endian + "II", hdr)   # 布局：类型在前，总长在后
            if blen < 12:
                return None
            body = src.read(blen - 8)
            if len(body) < blen - 8:
                break
            block = hdr + body
            if btype in (_PNG_SHB, _PNG_IDB):
                head += block
                continue
            if btype != _PNG_EPB:  # NRB/DSB/自定义块不影响帧序，跳过
                continue
            ts_hi, ts_lo = struct.unpack(endian + "II", block[12:20])
            if frames % chunk_frames == 0:
                if w:
                    w.close()
                path = os.path.join(d, f"chunk_{len(chunks) + 1:04d}.pcapng")
                w = open(path, "wb")
                w.write(head)
                chunks.append({"file": os.path.basename(path), "start": frames + 1, "count": 0})
            w.write(block)
            chunks[-1]["count"] += 1
            if first_epoch is None:
                first_epoch = ((ts_hi << 32) | ts_lo) / 1e6   # if_tsresol 默认微秒
            frames += 1
    finally:
        if w:
            w.close()
    if not chunks or not head:
        return None
    return _write_index(pcap, d, chunks, frames, first_epoch, chunk_frames)


def split_pcap(pcap: str, chunk_frames: int = CHUNK_FRAMES):
    """把大 pcap/pcapng 单遍切成 chunk_frames 帧一块的小文件。

    成功返回索引 dict（落盘 <pcap>_chunks/index.json）；格式不识别/IO 失败返回 None，
    调用方自动回退整包读，不影响功能。
    """
    d = _split_dir(pcap)
    try:
        os.makedirs(d, exist_ok=True)
        with open(pcap, "rb") as src:
            magic = src.read(4)
            if len(magic) < 4:
                return None
            src.seek(0)
            if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",
                         b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
                return _split_pcap_classic(src, pcap, d, chunk_frames)
            if magic == b"\x0a\x0d\x0d\x0a":
                return _split_pcapng(src, pcap, d, chunk_frames)
            return None
    except Exception:
        import traceback
        print("[packets] 预切分失败:", traceback.format_exc())
        return None


def get_split(pcap: str):
    """有效预切分索引；目录不存在或源文件已变化返回 None。"""
    try:
        with open(_index_path(pcap), "r", encoding="utf-8") as f:
            idx = json.load(f)
        if idx.get("size") != os.path.getsize(pcap) or idx.get("mtime") != os.path.getmtime(pcap):
            return None
        return idx
    except Exception:
        return None


def _do_split(pcap: str):
    print(f"[packets] _do_split 开始: {pcap}")
    try:
        with _SPLIT_LOCK:
            idx = get_split(pcap)          # 双检：别的线程可能刚切完
            if idx:
                return idx
            t0 = time.time()
            idx = split_pcap(pcap)
            if idx:
                print(f"[packets] 预切分完成: {idx['total']} 帧 -> {len(idx['chunks'])} 块, "
                      f"耗时 {time.time() - t0:.1f}s", flush=True)
            else:
                print(f"[packets] 预切分返回空（格式不支持?）: {pcap}")
            return idx
    except Exception:
        import traceback
        print("[packets] _do_split 异常:", traceback.format_exc())
        return None


def ensure_split(pcap: str, background: bool = False):
    """大包预切分入口：>10MB 且没有有效索引才切；background=True 在后台线程做不阻塞。"""
    try:
        if os.path.getsize(pcap) < SPLIT_MIN_SIZE:
            return None
    except OSError as e:
        print(f"[packets] ensure_split getsize 失败: {pcap} -> {e}")
        return None
    idx = get_split(pcap)
    if idx:
        return idx
    if background:
        print(f"[packets] 启动后台切分线程: {pcap}")
        threading.Thread(target=_do_split, args=(pcap,), daemon=True).start()
        return None
    return _do_split(pcap)


def remove_split(pcap: str):
    """删除预切分目录（随 pcap 清理）。逐文件删，避免整目录批量删除被安全策略拦截。"""
    d = _split_dir(pcap)
    if os.path.isdir(d):
        try:
            for f in os.listdir(d):
                try:
                    os.remove(os.path.join(d, f))
                except OSError:
                    pass
            try:
                os.rmdir(d)
            except OSError:
                pass
        except OSError:
            pass


def _frame_source(pcap: str, frame_no: int):
    """帧号 -> (tshark 输入文件, 该文件内的局部帧号)。无索引时回退整包。"""
    idx = get_split(pcap)
    if idx:
        for c in idx["chunks"]:
            if c["start"] <= frame_no <= c["end"]:
                return os.path.join(idx["dir"], c["file"]), frame_no - c["start"] + 1
    return pcap, frame_no


def _chunk_rows(pcap: str, idx: dict, chunk: dict, display_filter: str):
    """解析单个 chunk（带缓存），帧号/相对时间已还原为全局口径。返回 (rows, error)。"""
    path = os.path.join(idx["dir"], chunk["file"])
    try:
        key = (path, os.path.getmtime(path), display_filter)
    except OSError:
        return [], None
    with _CACHE_LOCK:
        if key in _CHUNK_ROWS:
            _CHUNK_ROWS.move_to_end(key)
            return _CHUNK_ROWS[key], None

    args = ["-r", path, "-T", "fields", "-E", "separator=/t", "-E", "quote=d"]
    for f in PACKET_FIELDS:
        args += ["-e", f]
    if display_filter:
        args += ["-Y", display_filter]
    p = _run(args)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        msg = next((l for l in err if "filter" in l.lower() or ".iteration" not in l.lower()),
                   err[-1] if err else "tshark error")
        return [], msg

    first_epoch = idx.get("first_epoch") or 0.0
    rows = []
    reader = csv.reader(io.StringIO(p.stdout.decode("utf-8", "replace")), delimiter="\t", quotechar='"')
    for parts in reader:
        if not parts or not any(parts):
            continue
        g = lambda i: parts[i] if len(parts) > i else ""
        no = g(0)
        if no.isdigit():
            no = str(int(no) + chunk["start"] - 1)
        epoch = g(2)
        try:
            tdisp = f"{float(epoch) - first_epoch:.9f}" if epoch else g(1)
        except ValueError:
            tdisp = g(1)
        rows.append({
            "no": no, "time": tdisp, "epoch": epoch,
            "src": _combine_src({"ip.src": g(3), "ipv6.src": g(4), "eth.src": g(5)}),
            "dst": _combine_dst({"ip.dst": g(6), "ipv6.dst": g(7), "eth.dst": g(8)}),
            "proto": g(9) or "-", "len": g(10), "info": g(11) or "",
        })

    with _CACHE_LOCK:
        _CHUNK_ROWS[key] = rows
        _CHUNK_ROWS.move_to_end(key)
        while len(_CHUNK_ROWS) > _CACHE_MAX * 4:
            _CHUNK_ROWS.popitem(last=False)
    return rows, None


def _list_from_chunks(pcap: str, idx: dict, page: int, size: int, display_filter: str):
    """预切分路径（仅无过滤浏览）：只读覆盖当前页的块，其余块完全不碰。"""
    start = (page - 1) * size
    want_from, want_to = start + 1, start + size      # 全局帧号（1-based）
    rows, base = [], None
    for c in idx["chunks"]:
        if c["end"] < want_from or c["start"] > want_to:
            continue
        if base is None:
            base = c["start"] - 1
        cr, err = _chunk_rows(pcap, idx, c, "")
        if err:
            return {"rows": [], "total": 0, "truncated": False, "error": err}
        rows.extend(cr)
        if len(rows) >= want_to - base:
            break
    off = (start - base) if base is not None else 0    # 页起点落在块中间时的偏移
    return {"rows": rows[off:off + size], "total": idx["total"],
            "truncated": False, "error": None}


def _list_whole(pcap: str, page: int, size: int, display_filter: str):
    """整包路径（小文件 / 索引未就绪时的回退）。"""
    def _pcap_mtime():
        try:
            return os.path.getmtime(pcap)
        except OSError:
            return 0

    cache_key = (pcap, _pcap_mtime(), display_filter)
    rows = None
    with _CACHE_LOCK:
        if cache_key in _LIST_CACHE:
            _LIST_CACHE.move_to_end(cache_key)
            rows = _LIST_CACHE[cache_key]

    if rows is None:
        args = ["-r", pcap, "-T", "fields", "-E", "separator=/t", "-E", "quote=d"]
        for f in PACKET_FIELDS:
            args += ["-e", f]
        if display_filter:
            args += ["-Y", display_filter]

        p = _run(args)
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", "replace").strip().splitlines()
            msg = next((l for l in err if "filter" in l.lower() or ".iteration" not in l.lower()), err[-1] if err else "tshark error")
            return {"rows": [], "total": 0, "truncated": False, "error": msg}

        rows = []
        reader = csv.reader(io.StringIO(p.stdout.decode("utf-8", "replace")), delimiter="\t", quotechar='"')
        for parts in reader:
            if not parts or not any(parts):
                continue
            g = lambda i: parts[i] if len(parts) > i else ""
            cols = {
                "no": g(0), "time": g(1), "epoch": g(2),
                "src": _combine_src({"ip.src": g(3), "ipv6.src": g(4), "eth.src": g(5)}),
                "dst": _combine_dst({"ip.dst": g(6), "ipv6.dst": g(7), "eth.dst": g(8)}),
                "proto": g(9) or "-", "len": g(10), "info": g(11) or "",
            }
            rows.append(cols)
            if len(rows) >= MAX_ROWS:
                break

        with _CACHE_LOCK:
            _LIST_CACHE[cache_key] = rows
            _LIST_CACHE.move_to_end(cache_key)
            while len(_LIST_CACHE) > _CACHE_MAX:
                _LIST_CACHE.popitem(last=False)

    total = len(rows)
    truncated = total >= MAX_ROWS
    start = (page - 1) * size
    return {"rows": rows[start:start + size], "total": total, "truncated": truncated, "error": None}


def list_packets(pcap: str, page: int = 1, size: int = 50, display_filter: str = ""):
    """分页取包列表。返回 dict：rows/total/truncated/error。

    无过滤（点包/翻页，最常用路径）：有预切分索引时按块读取，大包秒开；
    带过滤器：整包跑 tshark——过滤器语义（tcp.analysis.flags、http 等协议判断）
    依赖全文件的分析/会话状态，切块内跑会漏判，宁可慢不可错。
    整包路径同时若是大包则后台补切分供下次使用。
    """
    idx = get_split(pcap)
    if idx and not display_filter:
        return _list_from_chunks(pcap, idx, page, size, display_filter)
    ensure_split(pcap, background=True)
    return _list_whole(pcap, page, size, display_filter)


def packet_tree(pcap: str, frame_no: int) -> dict:
    """单包完整协议树（tshark -V 文本）。有预切分时只跑所在小块。"""
    src, local = _frame_source(pcap, frame_no)
    p = _run(["-r", src, "-Y", f"frame.number=={local}", "-V"])
    if p.returncode != 0:
        return {"text": "", "error": p.stderr.decode("utf-8", "replace").strip()}
    return {"text": p.stdout.decode("utf-8", "replace"), "error": None}


def packet_hex(pcap: str, frame_no: int) -> dict:
    """单包字节视图（tshark -x：十六进制 + ASCII）。有预切分时只跑所在小块。"""
    src, local = _frame_source(pcap, frame_no)
    p = _run(["-r", src, "-Y", f"frame.number=={local}", "-x"])
    if p.returncode != 0:
        return {"text": "", "error": p.stderr.decode("utf-8", "replace").strip()}
    return {"text": p.stdout.decode("utf-8", "replace"), "error": None}


import re as _re

_HEX_LINE = _re.compile(r"^[0-9a-f]{4}\s\s")


def packet_detail(pcap: str, frame_no: int) -> dict:
    """单包详情一次调用拿全：协议树(-V) + 字节视图(-x) 合并输出再切分，进程开销减半。
    有预切分时只跑所在小块，大包点包不再等整包扫描。"""
    src, local = _frame_source(pcap, frame_no)
    p = _run(["-r", src, "-Y", f"frame.number=={local}", "-V", "-x"])
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip()
        return {"tree": "", "hex": "", "error": err}
    out = p.stdout.decode("utf-8", "replace")
    lines = out.splitlines()
    hex_start = None
    for i, line in enumerate(lines):
        if _HEX_LINE.match(line):
            hex_start = i
            break
    if hex_start is None:
        return {"tree": out, "hex": "", "error": None}
    tree = "\n".join(lines[:hex_start]).rstrip() + "\n"
    hex_text = "\n".join(lines[hex_start:])
    return {"tree": tree, "hex": hex_text, "error": None}


def packet_stream_info(pcap: str, frame_no: int):
    """该帧所属的传输层流：{'transport': 'tcp'|'udp', 'stream': N}，非流包返回 None。

    注意必须整包跑：stream id 是全文件编号，小块里跑会拿到局部编号导致流追踪错位。
    """
    p = _run(["-r", pcap, "-Y", f"frame.number=={frame_no}", "-T", "fields",
              "-e", "tcp.stream", "-e", "udp.stream"])
    if p.returncode != 0:
        return None
    # 只去行尾，不能 strip() 整行——首字段为空时开头的 \t 是语义的一部分
    parts = p.stdout.decode("utf-8", "replace").rstrip("\r\n").split("\t")
    tcp_s = parts[0].strip() if parts else ""
    udp_s = parts[1].strip() if len(parts) > 1 else ""
    if tcp_s not in ("", "-") and tcp_s.isdigit():
        return {"transport": "tcp", "stream": int(tcp_s)}
    if udp_s not in ("", "-") and udp_s.isdigit():
        return {"transport": "udp", "stream": int(udp_s)}
    return None


def _decode_payload(hexstr: str) -> str:
    try:
        raw = bytes.fromhex(hexstr.replace(":", ""))
    except Exception:
        return "[无法解析的负载]"
    text = raw.decode("utf-8", "replace")
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if len(text) and printable / len(text) < 0.7:
        preview = raw[:48].hex(" ")
        more = f" …(+{len(raw) - 48} 字节)" if len(raw) > 48 else ""
        return f"[二进制负载 {len(raw)} 字节] {preview}{more}"
    return text


def _hexdump(data: bytes, width: int = 16) -> str:
    """标准 hexdump：偏移 + 十六进制 + ASCII（不可打印用 .）"""
    lines = []
    for off in range(0, len(data), width):
        row = data[off:off + width]
        hexs = " ".join(f"{b:02x}" for b in row)
        hexs = hexs.ljust(width * 3 - 1)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{off:08x}  {hexs}  |{ascii_}|")
    return "\n".join(lines)


def follow_stream(pcap: str, transport: str, stream_id: int):
    """还原一条 TCP/UDP 流的双向对话。

    返回 {client, server, chunks:[{dir, frames, text}]}；方向以流中首个包的源端为客户端。
    """
    sf = f"{transport}.stream"
    p = _run(["-r", pcap, "-Y", f"{sf}=={stream_id}", "-T", "fields",
              "-E", "separator=/t",
              "-e", "frame.number", "-e", "ip.src", "-e", "ipv6.src",
              "-e", f"{transport}.srcport", "-e", f"{transport}.payload"])
    if p.returncode != 0:
        return {"error": p.stderr.decode("utf-8", "replace").strip()}

    client, server, chunks = None, None, []
    import csv as _csv
    import io as _io
    for parts in _csv.reader(_io.StringIO(p.stdout.decode("utf-8", "replace")), delimiter="\t"):
        if not parts or not any(parts):
            continue
        g = lambda i: parts[i].strip() if len(parts) > i else ""
        frame, src4, src6, sport, payload = g(0), g(1), g(2), g(3), g(4)
        src = src4 or src6
        if client is None and src and sport:
            client = (src, sport)
            server = None
        if not payload or payload == "-":
            continue
        peer = (src, sport)
        direction = "c2s" if peer == (client or peer) else "s2c"
        text = _decode_payload(payload)
        try:
            raw = bytes.fromhex(payload.replace(":", "").replace(" ", ""))
        except ValueError:
            raw = b""
        if chunks and chunks[-1]["dir"] == direction:
            chunks[-1]["frames"].append(frame)
            chunks[-1]["text"] += text
            chunks[-1]["raw"] += raw
        else:
            chunks.append({"dir": direction, "frames": [frame],
                           "from": f"{src}:{sport}", "text": text, "raw": raw})
    # 二进制判定 + hex 预览（RDP/TLS 这类流按文本显示只会是乱码）
    for c in chunks:
        raw = c.pop("raw", b"")
        c["size"] = len(raw)
        sample = raw[:65536]
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        c["binary"] = bool(sample) and printable / len(sample) < 0.90
        if c["binary"]:
            c["hex"] = _hexdump(sample)
    # server 端点 = 服务端方向首个 chunk 的来源
    for c in chunks:
        if c["dir"] == "s2c":
            server = c["from"]
            break
    return {"client": ":".join(client) if client else "",
            "server": server or "", "chunks": chunks, "error": None}


def follow_stream_raw(pcap: str, transport: str, stream_id: int):
    """流内全部负载原始字节（按帧序拼接），供文件提取用。返回 (payloads:[(frame, bytes)], error)。"""
    sf = f"{transport}.stream"
    p = _run(["-r", pcap, "-Y", f"{sf}=={stream_id}", "-T", "fields",
              "-E", "separator=/t",
              "-e", "frame.number", "-e", f"{transport}.payload"])
    if p.returncode != 0:
        return [], p.stderr.decode("utf-8", "replace").strip()
    out = []
    import csv as _csv
    import io as _io
    for parts in _csv.reader(_io.StringIO(p.stdout.decode("utf-8", "replace")), delimiter="\t"):
        if not parts or not any(parts):
            continue
        frame = parts[0].strip()
        payload = parts[1].strip() if len(parts) > 1 else ""
        if not payload or payload == "-":
            continue
        try:
            out.append((frame, bytes.fromhex(payload.replace(":", ""))))
        except Exception:
            continue
    return out, None


def resolve_pcap(storage, task_id: str) -> str:
    """task_id（支持 latest）→ pcap 路径。"""
    tasks = storage.list_tasks()
    if task_id in (None, "", "latest"):
        if not tasks:
            return None
        return tasks[0].get("pcap_path")
    for t in tasks:
        if t["id"] == task_id:
            return t.get("pcap_path")
    return None
