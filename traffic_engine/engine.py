# -*- coding: utf-8 -*-
"""引擎编排：tshark 流式解析 → IP 归属 → HTTP 配对 → 批量落库。

规则检测不在这里做：解析落库后由 Rust 扩展 `trafficpro.scan_sqlite()` 接手。
流水线保持单线程顺序（配对必须保序），batch_size 攒批 executemany 落库。
"""
import time

from .capture import open_pcap_stream
from .tshark import find_tshark, build_command, TSHARK_FIELDS
from .protocols.http import DISPLAY_FILTER, parse_csv_line, to_record, HttpPairing, summarize_segment
from .protocols.http2 import H2Pairing


def analyze(pcap_path: str, storage, protocol: str = "http",
            sslkeylogfile: str = None, batch_size: int = 500,
            progress=None, stop_check=None,
            task_id: str = None, name: str = None, enable_split: bool = True):
    """解析 pcap 并落库。返回 (task_id, session_count, elapsed)。

    protocol   : 协议插件名（当前 http；dns/tls 为预留扩展点）
    progress   : callable(done_rows)
    stop_check : callable() -> bool，返回 True 中止
    task_id    : 指定任务 ID（为空则自动生成）
    name       : 任务显示名（为空则取文件名）
    """
    if protocol != "http":
        raise NotImplementedError(f"协议插件 {protocol} 为预留扩展点")

    tshark = find_tshark()
    cmd = build_command(pcap_path, tshark, TSHARK_FIELDS, DISPLAY_FILTER, sslkeylogfile)
    task_id = task_id or f"task_{int(time.time() * 1000)}"
    storage.begin_task(task_id, name or pcap_path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1], pcap_path)

    from .enrich import IpLocator
    pairing = HttpPairing()
    h2 = H2Pairing()
    locator = IpLocator()

    t0 = time.time()
    rows = 0
    sessions = 0
    proc = None
    status = "done"
    buf: list = []

    def _flush():
        if buf:
            storage.write_sessions(task_id, buf)
            storage.commit()
            buf.clear()
            if progress:
                progress(rows)

    try:
        proc, stream = open_pcap_stream(cmd)
        for line in stream:
            if stop_check and stop_check():
                proc.kill()
                status = "stopped"
                break
            line = line.strip()
            if not line:
                continue
            parts = parse_csv_line(line)
            # HTTP/2：有 http2 头部或 DATA 就交给 h2 配对，不走 HTTP/1.x 的记录器
            if len(parts) > 20 and (parts[18] or parts[20]):
                try:
                    h2.feed(frame=parts[16], tcp_stream=parts[0], streamids=parts[17],
                            names=parts[18], values=parts[19], data_hex=parts[20],
                            src_ip=parts[10], dst_ip=parts[21] if len(parts) > 21 else "",
                            epoch=parts[22] if len(parts) > 22 else "")
                except Exception:
                    pass
                continue
            try:
                rec = to_record(parts, locator)
            except Exception:
                continue
            # 兜底：没有方法/URI/状态码的行不是有效 HTTP 会话，别写进库
            if not (rec.get("method") or rec.get("status_code") or rec.get("uri")):
                continue
            rows += 1
            for seg in pairing.feed(rec):
                buf.append(summarize_segment(seg))
                sessions += 1
                if len(buf) >= batch_size:
                    _flush()
        if status != "stopped":
            for seg in h2.flush():
                buf.append(summarize_segment(seg))
                sessions += 1
            for seg in pairing.flush_all():
                buf.append(summarize_segment(seg))
                sessions += 1
    except Exception as e:
        status = f"error: {e}"
    finally:
        if proc and proc.poll() is None:
            proc.kill()
    _flush()
    storage.commit()
    elapsed = time.time() - t0
    storage.finish_task(task_id, sessions, status[:60] if status != "done" else status,
                        parse_seconds=elapsed)
    if status == "done" and enable_split:
        try:                       # 大包解析完成后后台预切分，包浏览器翻页/点包走小块
            from . import packets as _pk
            _pk.ensure_split(pcap_path, background=True)
        except Exception:
            pass
    return task_id, sessions, elapsed
