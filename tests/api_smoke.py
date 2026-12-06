# -*- coding: utf-8 -*-
"""在线检查（需 Web 服务）：全 API 冒烟，覆盖上传→解析→查询→导出→删除全链路。

运行前提：webapp/app.py 已启动（http://127.0.0.1:5002）
"""
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import BASE, Checker, delete, get, post_json, put_json, sample_pcap, service_up  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def upload(pcap_path, filename="smoke_e2e.pcap"):
    boundary = "----wbtest"
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n\r\n').encode() \
        + open(pcap_path, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(BASE + "/api/upload", data=body, method="POST",
                                 headers={"Content-Type": "multipart/form-data; boundary=" + boundary})
    with OPENER.open(req, timeout=120) as r:
        return __import__("json").loads(r.read())


def main():
    c = Checker("全 API 冒烟")
    if not service_up(wait_seconds=3):
        c.ok("服务可达", False, f"{BASE} 未启动")
        return c.done()

    with OPENER.open(BASE + "/", timeout=10) as r:
        h = r.read().decode("utf-8")
    c.ok("首页加载", "TrafficPro" in h)

    tl = get("/api/tasks")["data"]
    c.ok("任务列表", isinstance(tl, list) and len(tl) > 0)
    tid = tl[0]["id"]

    # ---- 会话 ----
    s = get("/api/sessions?" + urllib.parse.urlencode({"task_id": tid, "page": 1, "size": 20}))["data"]
    c.ok("会话分页", isinstance(s["rows"], list))
    if s["rows"]:
        pid = s["rows"][0]["pair_id"]
        d = get(f"/api/session/{tid}/{urllib.parse.quote(pid)}")["data"]
        c.ok("会话详情", "req_headers" in d and "dangers" in d)
        c.ok("大字段已截断（hex ≤ 8192 字符）", len(d.get("req_body_hex") or "") <= 8192)
    kw = get("/api/sessions?" + urllib.parse.urlencode({"task_id": tid, "keyword": "zzz不存在"}))["data"]
    c.ok("关键词过滤", kw["total"] == 0)
    c.ok("风险过滤", isinstance(get("/api/sessions?" + urllib.parse.urlencode({"task_id": tid, "risk": "1"}))["data"]["total"], int))

    # ---- 风险 ----
    ri = get("/api/risks?" + urllib.parse.urlencode({"task_id": tid}))["data"]
    c.ok("风险列表", isinstance(ri["total"], int) and isinstance(ri["rows"], list))
    ri2 = get("/api/risks?" + urllib.parse.urlencode({"task_id": tid, "severity": "高危"}))["data"]
    c.ok("风险严重度过滤", isinstance(ri2["total"], int))

    # ---- 规则 CRUD ----
    rl = get("/api/rules")["data"]
    c.ok("规则列表（> 1300 条正则）", sum(len(r["rules"]) for r in rl["list"]) > 1300)
    created = post_json("/api/rules", {"name": "冒烟规则", "rules": [r"smoke-\d+"], "severity": ["低危"]})
    rid = created.get("rule_id") or (created.get("data") or {}).get("rule_id")
    c.ok("规则创建", bool(rid))
    if rid:
        c.ok("规则更新", put_json(f"/api/rules/{rid}", {"rules": [r"smoke-\w+"]}).get("code", 0) == 0)
        c.ok("规则删除", delete(f"/api/rules/{rid}").get("code", 0) == 0)
    try:
        post_json("/api/rules", {"name": "坏正则", "rules": ["([unclosed"]})
        c.ok("坏正则被拒", False, "未拒绝")
    except urllib.error.HTTPError as e:
        c.ok("坏正则被拒", e.code == 400, f"HTTP {e.code}")

    # ---- 数据包 ----
    pk = get("/api/packets?" + urllib.parse.urlencode({"task_id": tid, "page": 1, "size": 15}))["data"]
    c.ok("包列表", pk["total"] > 0 and len(pk["rows"]) > 0)
    pkf = get("/api/packets?" + urllib.parse.urlencode({"task_id": tid, "filter": "tcp.port==80"}))["data"]
    c.ok("显示过滤器", pkf.get("error") is None)
    c.ok("坏过滤器报错", get("/api/packets?" + urllib.parse.urlencode({"task_id": tid, "filter": "!!bad((("})).get("code") == 1)
    if pk["rows"]:
        fno = pk["rows"][0]["no"]
        dt = get(f"/api/packet/detail?task_id={tid}&frame={fno}")["data"]
        c.ok("包详情（树 + hex）", bool(dt["tree"]) and "hex" in dt)
        fs = get(f"/api/packet/follow?task_id={tid}&frame={fno}")
        c.ok("流追踪（含非流包拒绝分支）", fs.get("code") in (0, 2))

    # ---- 提取 ----
    ex = post_json("/api/extract", {"task_id": tid, "frame": 1})
    c.ok("文件提取（含拒绝分支）", ex.get("code") in (0, 1, 2))
    c.ok("提取文件列表", isinstance(get("/api/extract/files")["data"], list))

    # ---- 上传 → 解析 → 导出 → 删除 ----
    c.ok("上传提交", upload(sample_pcap())["code"] == 0)
    new_tid = None
    for _ in range(60):
        cand = [t for t in get("/api/tasks")["data"] if "smoke_e2e" in t["name"] and t["status"] == "done"]
        if cand:
            new_tid = cand[0]["id"]
            break
        time.sleep(1)
    c.ok("解析完成", new_tid is not None)
    if new_tid:
        q = urllib.parse.urlencode({"task_id": new_tid})
        with OPENER.open(BASE + "/api/export?" + q, timeout=60) as r:
            c.ok("导出明文 txt", len(r.read()) > 0)
        de = post_json("/api/tasks/delete", {"task_id": new_tid})
        c.ok("任务删除", de["code"] == 0 and de["data"]["sessions_deleted"] >= 0)
    return c.done()


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
