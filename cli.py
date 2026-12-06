# -*- coding: utf-8 -*-
"""流量分析专项平台 CLI。

用法：
  python cli.py analyze <pcap> [--db 路径] [--sslkeys sslkeys.log]
  python cli.py tasks
  python cli.py show <task_id> [--limit 20] [--offset 0]
  python cli.py export <task_id> -o out.txt
"""
import argparse
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from traffic_engine.engine import analyze            # noqa: E402
from traffic_engine.storage import get_storage       # noqa: E402
import trafficpro                                   # noqa: E402
from traffic_engine import packets as pkts           # noqa: E402


def cmd_analyze(args):
    if not Path(args.pcap).exists():
        print(f"[!] 文件不存在: {args.pcap}")
        return 1
    storage = get_storage("sqlite", db_path=args.db)
    print(f"[*] 解析中: {args.pcap}（tshark 解析 + Rust 规则检测）")
    t0 = time.time()

    def progress(rows):
        print(f"    ... 已处理 {rows} 行", flush=True)

    task_id, sessions, elapsed = analyze(
        args.pcap, storage,
        sslkeylogfile=args.sslkeys,
        progress=progress,
    )
    stats = trafficpro.scan_sqlite(
        args.db, task_id,
        baseline_rules_path="config_baseline.yaml",
        rules_lib_dir="lib",
        rules_db_path=args.db,
    )
    print(f"[+] 规则检测: {stats}")
    print(f"[+] 完成 task_id={task_id}")
    risky = storage.count_sessions(task_id, risk=True)
    print(f"    会话数: {sessions}（命中风险 {risky}）  耗时: {elapsed:.1f}s  库: {args.db}")
    return 0


def cmd_tasks(_args):
    storage = get_storage("sqlite", db_path=_args.db)
    tasks = storage.list_tasks()
    if not tasks:
        print("(暂无任务)")
        return 0
    print(f"{'task_id':<22}{'会话数':>8}  {'状态':<8}名称")
    for t in tasks:
        print(f"{t['id']:<22}{t['session_count'] or 0:>8}  {t['status']:<8}{t['name']}")
    return 0


def _resolve_task(storage, task_id: str) -> str:
    """支持 task_id 传 latest，自动取最新任务。"""
    if task_id and task_id.lower() != "latest":
        return task_id
    tasks = storage.list_tasks()
    if not tasks:
        print("(暂无任务)")
        sys.exit(1)
    return tasks[0]["id"]


def cmd_show(args):
    storage = get_storage("sqlite", db_path=args.db)
    args.task_id = _resolve_task(storage, args.task_id)
    print(f"[task] {args.task_id}")
    rows = storage.show_sessions(args.task_id, limit=args.limit, offset=args.offset)
    if not rows:
        print("(无会话，检查 task_id)")
        return 1
    print(f"{'pair_id':<14}{'方法':<6}{'状态':<5}{'风险':>4}  {'IP':<18}{'时间':<20}URI")
    for r in rows:
        print(f"{r['pair_id']:<14}{(r['method'] or '-'):<6}{(r['status_code'] or '-'):<5}"
              f"{r.get('danger_count') or 0:>4}  {(r['client_ip'] or '-'):<18}{(r['request_time'] or '-'):<20}{(r['uri'] or '-')[:60]}")
    return 0


def cmd_export(args):
    storage = get_storage("sqlite", db_path=args.db)
    args.task_id = _resolve_task(storage, args.task_id)
    print(f"[task] {args.task_id}")
    text = storage.export_text(args.task_id)
    if not text.strip():
        print("(无可导出内容)")
        return 1
    out = args.output or f"traffic_{args.task_id}.txt"
    Path(out).write_text(text, encoding="utf-8")
    print(f"[+] 已导出 {out}（{len(text)} 字符）")
    return 0


def cmd_packets(args):
    storage = get_storage("sqlite", db_path=args.db)
    pcap = pkts.resolve_pcap(storage, args.task)
    if not pcap or not Path(pcap).exists():
        print("[!] 找不到对应的 pcap 文件")
        return 1
    d = pkts.list_packets(pcap, page=args.page, size=args.limit, display_filter=args.filter or "")
    if d["error"]:
        print(f"[!] 过滤器错误: {d['error']}")
        return 1
    print(f"[pcap] {pcap}  共 {d['total']} 个包{'（截断）' if d['truncated'] else ''}")
    print(f"{'No.':<8}{'Time':<14}{'Source':<22}{'Destination':<22}{'Protocol':<10}{'Len':<7}Info")
    for r in d["rows"]:
        print(f"{r['no']:<8}{(r['time'] or '0'):<14}{r['src']:<22}{r['dst']:<22}{r['proto']:<10}{r['len']:<7}{r['info'][:70]}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="流量分析专项平台 CLI")
    ap.add_argument("--db", default=str(PROJECT_ROOT / "data" / "trafficpro.db"), help="SQLite 库路径")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("analyze", help="解析 pcap")
    p.add_argument("pcap")
    p.add_argument("--sslkeys", default=None, help="sslkeys.log（HTTPS 解密）")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("tasks", help="任务列表")
    p.set_defaults(func=cmd_tasks)

    p = sub.add_parser("show", help="查看会话")
    p.add_argument("task_id")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--offset", type=int, default=0)
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("export", help="导出明文")
    p.add_argument("task_id")
    p.add_argument("-o", "--output", default=None)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("packets", help="数据包列表（全协议，支持 Wireshark 过滤器）")
    p.add_argument("task", help="task_id / latest / pcap 文件路径")
    p.add_argument("-f", "--filter", default="", help="显示过滤器（Wireshark 语法），如 tcp.port==8000")
    p.add_argument("--page", type=int, default=1)
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_packets)

    args = ap.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
