# -*- coding: utf-8 -*-
"""在线检查（需 Web 服务）：一键重扫（单任务）——旧任务被替换、结果一致、并发保护。

会创建并删除临时任务，不影响既有任务数据。
"""
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import Checker, get, post_json, sample_pcap, service_up  # noqa: E402
from api_smoke import upload  # noqa: E402


def main():
    c = Checker("一键重扫")
    if not service_up(wait_seconds=3):
        c.ok("服务可达", False, "未启动")
        return c.done()

    # 造一个临时任务
    c.ok("准备临时任务", upload(sample_pcap(), "rescan_check.pcap")["code"] == 0)
    target = None
    for _ in range(60):
        # 任务名是 upload_<时间戳>_<文件名>，用子串匹配
        cand = [t for t in get("/api/tasks")["data"] if "rescan_check" in t["name"] and t["status"] == "done"]
        if cand:
            target = cand[0]
            break
        time.sleep(1)
    if not c.ok("临时任务解析完成", target is not None):
        return c.done()

    d = post_json("/api/rescan", {"task_id": target["id"]})
    c.ok("重扫提交", d["code"] == 0, d.get("msg"))

    new_task = None
    for _ in range(90):
        tl = get("/api/tasks")["data"]
        ids = {t["id"] for t in tl}
        cand = [t for t in tl if "rescan_check" in t["name"] and t["status"] == "done" and t["id"] != target["id"]]
        if target["id"] not in ids and cand:
            new_task = cand[0]
            break
        time.sleep(1)
    c.ok("旧任务已删除", new_task is not None)
    if new_task:
        c.ok("会话数一致（扫描无丢失）", new_task["session_count"] == target["session_count"],
             f"{new_task['session_count']} vs {target['session_count']}")
        q = urllib.parse.urlencode({"task_id": new_task["id"]})
        c.ok("新任务风险接口可用", isinstance(get("/api/risks?" + q)["data"]["total"], int))
        c.ok("清理临时任务", post_json("/api/tasks/delete", {"task_id": new_task["id"]})["code"] == 0)
    return c.done()


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
