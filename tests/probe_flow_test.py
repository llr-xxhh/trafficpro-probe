# -*- coding: utf-8 -*-
"""探针握手流程的端到端测试：真实探针 exe + 真实中心蓝图 + 假 tshark（probe_fake/，缺了会自动编译）。
用便携版自带的 Python 运行： 便携版\\runtime\\python\\python.exe tests\\probe_flow_test.py
临时文件放系统临时目录，结束时清掉，并把拉起的探针整棵进程树结束掉。"""
import json, os, queue, shutil, sqlite3, subprocess, sys, tempfile, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORTABLE = Path(os.environ.get("TP_PORTABLE") or HERE.parent.parent / "TrafficPro-H探针版-便携版")
sys.path.insert(0, str(PORTABLE / "app" / "webapp"))
T = Path(tempfile.mkdtemp(prefix="tp_probe_test_"))
FAKE = T / "fake-tshark.exe"
PORT = int(os.environ.get("TP_TEST_PORT") or 5731)
UNIT = "\x1f"

from flask import Flask, request
from werkzeug.serving import make_server
import probe_center


class Store:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()

    def finish_task(self, *a, **k):
        pass


class _Log:
    conn = None


results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "   <- " + str(detail)[:300]), flush=True)


def main():
    st = Store()
    logs = []
    data_dir = Path(tempfile.mkdtemp(prefix="tp_center_"))
    ctx = {"storage": lambda: st, "log": logs.append, "data": data_dir,
           "parse": lambda *a: ("t", 0, 0, 3), "detect": lambda *a: None,
           "sync": lambda *a: None, "alerts": lambda *a: None}
    app = Flask("t")
    probe_center.init(app, ctx)
    srv = make_server("127.0.0.1", PORT, app, threaded=True)
    seen = []

    @app.after_request
    def _rec(resp):
        if request.path == "/api/probe/register":
            seen.append((time.strftime("%H:%M:%S"), resp.status_code, resp.get_data(as_text=True)[:160]))
        return resp

    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = app.test_client()
    import urllib.request
    try:
        who = urllib.request.urlopen("http://127.0.0.1:%d/api/probes" % PORT, timeout=3).read()[:80]
        print("经真实端口访问本测试中心:", who, flush=True)
    except Exception as e:
        print("经真实端口访问失败:", e, flush=True)

    # 两个探针身份：A 走「先回连→报网卡→中心选」；B 的 probe.json 预填了网卡
    ids = {}
    for tag in ("A", "B"):
        r = c.post("/api/probes/create", json={"name": "测试探针" + tag}).get_json()
        assert r["code"] == 0, r
        ids[tag] = (r["data"]["id"], r["data"]["token"])

    exe_src = PORTABLE / "app" / "realtime" / "tshark-live.exe"
    # 优先测刚编译出来的那份；便携版里的可能被运行中的中心占用，也可能是旧版
    new_exe = HERE.parent / "realtime" / "tshark-live.exe"
    if not new_exe.is_file():
        new_exe = exe_src
    subprocess.run(["go", "build", "-o", str(FAKE), "."], cwd=HERE / "probe_fake", check=True,
                   capture_output=True)   # 每次重编假 tshark，保证与源码一致
    fake_log = T / "fake_tshark.log"
    fake_log.write_text("", encoding="utf-8")
    procs = {}

    def start(tag, pre_iface="", exe=None):
        home = T / ("home_" + tag)
        shutil.rmtree(home, ignore_errors=True)
        home.mkdir()
        shutil.copyfile(exe or new_exe, home / "tshark-live.exe")   # 便携版里的 exe 被运行中的中心占用，用编译产物
        pid, token = ids[tag]
        cfg = {"mode": "probe", "center": "http://127.0.0.1:%d" % PORT, "probe_id": pid, "token": token,
               "iface": pre_iface, "ring_mb": 1, "ring_files": 4, "sample_rate": 1}
        (home / "probe.json").write_text(json.dumps(cfg), encoding="utf-8")
        env = dict(os.environ, FAKE_LOG=str(fake_log))
        procs[tag] = subprocess.Popen(
            [str(home / "tshark-live.exe"), "-tshark", str(FAKE),
             "-ringdir", str(home / "ring"), "-addr", "127.0.0.1:5741"],
            cwd=str(home), env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        return procs[tag]

    def stop(tag):
        p = procs.pop(tag, None)
        if p:
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
            p.wait(timeout=10)

    def row(tag):
        pid = ids[tag][0]
        return next(x for x in c.get("/api/probes").get_json()["data"] if x["id"] == pid)

    def wait(tag, fn, timeout=15):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            last = row(tag)
            if fn(last):
                return last
            time.sleep(0.4)
        return last

    def fake_calls():
        out = []
        for line in fake_log.read_text(encoding="utf-8").splitlines():
            if line:
                out.append(line.split(UNIT))
        return out

    try:
        # ---------- B：分片粒度（纯函数 + 一遍 tick） ----------
        tnow = 1796553600.0
        check("P1 刚拉过、没数据时不拉", probe_center._pull_due({"pull_at": tnow - 10, "pull_bytes": 0, "counters": "{}"}, tnow) is False)
        check("P2 攒够时间（默认 300 秒）就拉",
              probe_center._pull_due({"pull_at": tnow - 301, "pull_bytes": 0, "counters": "{}"}, tnow) is True)
        check("P3 攒够 32MB 就拉", probe_center._pull_due(
            {"pull_at": tnow - 10, "pull_bytes": 0, "counters": json.dumps({"up": 20 * 1048576, "down": 13 * 1048576})}, tnow) is True)
        check("P4 只攒了 1.4MB 不拉", probe_center._pull_due(
            {"pull_at": tnow - 10, "pull_bytes": 0, "counters": json.dumps({"up": 700000, "down": 700000})}, tnow) is False)
        check("P5 探针重启、计数变小立刻收一次", probe_center._pull_due(
            {"pull_at": tnow - 10, "pull_bytes": 5 * 1048576, "counters": json.dumps({"up": 100, "down": 100})}, tnow) is True)
        check("P6 默认粒度是 5 分钟 / 32MB", probe_center.SHARD_SEC == 300 and probe_center.SHARD_MB == 32,
              (probe_center.SHARD_SEC, probe_center.SHARD_MB))
        pid_b = "probe_tick_test"
        probe_center.PROBES[pid_b] = {"id": pid_b, "name": pid_b, "last_seen": tnow, "last_ingested": 0,
                                      "pull_at": tnow - 301, "pull_bytes": 0, "counters": "{}"}
        probe_center.QUEUES[pid_b] = queue.Queue()
        probe_center._pull_tick(tnow)
        probe_center._pull_tick(tnow + 1)
        nq = probe_center.QUEUES[pid_b].qsize()
        check("P7 同一分片窗口内只下发一次 pull", nq == 1, nq)
        probe_center.PROBES.pop(pid_b, None)
        probe_center.QUEUES.pop(pid_b, None)

        # ---------- M：数据维护（清日志 / 清旧分片 / 清旧任务） ----------
        import os as _os
        (data_dir / "web.log").write_text("x" * 1000, encoding="utf-8")
        pdir = data_dir / "probes" / "pm"
        pdir.mkdir(parents=True, exist_ok=True)
        old_shard = pdir / "shard_old.pcap"
        new_shard = pdir / "shard_new.pcap"
        old_shard.write_bytes(b"\xd4\xc3\xb2\xa1" + b"0" * 496)
        new_shard.write_bytes(b"\xd4\xc3\xb2\xa1" + b"0" * 196)
        ten_days = time.time() - 10 * 86400
        _os.utime(old_shard, (ten_days, ten_days))
        r = c.get("/api/maint/status").get_json()["data"]
        check("M1 状态接口统计日志与分片", r["log_bytes"] == 1000 and r["shard_count"] == 2 and r["shard_bytes"] == 700, r)
        r = c.post("/api/maint/clean", json={"logs": True, "shards_days": 1}).get_json()["data"]
        check("M2 清日志 + 删 1 天前的分片", r["logs"] == 1 and r["shards"] == 1 and not old_shard.exists(), r)
        check("M3 新分片没被误删", new_shard.exists(), r)
        check("M4 释放字节数对得上", r["freed"] == 1000 + 500, r["freed"])
        check("M5 日志已清空", (data_dir / "web.log").stat().st_size == 0)
        r = c.post("/api/maint/clean", json={"shards_days": 0}).get_json()["data"]
        check("M6 shards_days=0 删全部分片", r["shards"] == 1 and not new_shard.exists(), r)
        r = c.post("/api/maint/clean", json={"tasks_days": 7, "vacuum": True})
        check("M7 老库没有 tasks 表也不报错", r.status_code == 200 and r.get_json()["code"] == 0, r.status_code)
        dbp = data_dir / "trafficpro.db"
        vc = sqlite3.connect(str(dbp))
        vc.execute("CREATE TABLE t(x BLOB)")
        vc.execute("INSERT INTO t VALUES(zeroblob(2000000))")
        vc.commit()
        vc.execute("DELETE FROM t")
        vc.commit()
        vc.close()
        big = dbp.stat().st_size
        r = c.post("/api/maint/clean", json={"vacuum": True}).get_json()["data"]
        check("M8 压缩用独立连接把库文件缩小并回报前后大小",
              r["vacuum"] and r["db_after"] < r["db_before"] == big and dbp.stat().st_size == r["db_after"], r)

        # ---------- A：不预填网卡 ----------
        n0 = len(fake_calls())
        start("A")
        a = wait("A", lambda x: x["online"], 12)
        check("A1 探针先回连中心（在线）", a["online"], a)
        check("A2 回连后中心记录系统类型", a["os"] == "windows", a.get("os"))
        time.sleep(2.5)
        a = row("A")
        check("A3 未选网卡时不抓包（状态=未抓包）", (a["capture"] or {}).get("kind") in ("", "stopped", None), a["capture"])
        caps = [x for x in fake_calls()[n0:] if "-i" in x]
        check("A4 未选网卡时没有起过抓包进程（无 -i 调用）", not caps, caps)
        a = wait("A", lambda x: len(x["ifaces"]) > 0, 12)
        names = [i["name"] for i in a["ifaces"]]
        check("A5 探针上报了网卡清单（2 块）", len(names) == 2 and names[0].startswith("\\Device\\NPF_"), names)
        check("A6 网卡说明已拆出来", a["ifaces"] and a["ifaces"][0]["desc"] == "以太网", a["ifaces"])
        check("A7 列表接口不再带令牌原文", "token" not in a and "token_hash" not in a, [k for k in a if "token" in k])

        want = names[1]
        r = c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": want}).get_json()
        check("A8 中心下发网卡被接受且探针在线", r["code"] == 0 and r["data"]["online"] is True, r)
        a = wait("A", lambda x: (x["capture"] or {}).get("kind") == "running", 12)
        check("A9 下发后探针开始抓包", (a["capture"] or {}).get("kind") == "running" and a["capture"]["iface"] == want, a["capture"])
        caps = [x for x in fake_calls()[n0:] if "-i" in x]
        check("A10 抓包进程用的是中心选的网卡", caps and caps[0][caps[0].index("-i") + 1] == want, caps[:1])
        check("A11 状态文字", a["capture_text"] == "抓包中 · " + want, a["capture_text"])

        # A11b: 抓包进程被强杀（模拟 tshark 崩溃 / 驱动异常）后要自己重起，不能就此停手
        before = len([x for x in fake_calls() if "-i" in x])
        subprocess.run(["taskkill", "/IM", "fake-tshark.exe", "/F"], capture_output=True)
        end = time.time() + 30
        while time.time() < end and len([x for x in fake_calls() if "-i" in x]) <= before:
            time.sleep(0.5)
        after = len([x for x in fake_calls() if "-i" in x])
        a = wait("A", lambda x: (x["capture"] or {}).get("kind") == "running" and "环形缓冲" in x["capture"].get("msg", ""), 25)
        check("A11b 抓包进程被强杀后自动重起并恢复抓包", after > before and (a["capture"] or {}).get("kind") == "running",
              (before, after, a["capture"]))

        # A11c：中心按分片粒度主动拉一片（临时把粒度设成 6 秒，验证 pull→合并→上传→落盘整条链）
        probe_center.SHARD_SEC = 6
        try:
            time.sleep(7)
            probe_center._pull_tick()
            pdir = data_dir / "probes" / ids["A"][0]
            got = []
            for _ in range(40):
                got = sorted(pdir.glob("shard_*.pcap")) if pdir.is_dir() else []
                if got:
                    break
                time.sleep(0.5)
            check("A11c 中心下发 pull 后探针把缓存合并成一片回传", bool(got) and got[0].stat().st_size > 24,
                  [str(g) for g in got])
        finally:
            probe_center.SHARD_SEC = 300

        r = c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": "\\Device\\NPF_{NOT-IN-LIST}"}).get_json()
        check("A12 不在清单里的网卡被拒绝", r["code"] == 1 and "清单" in r["msg"], r)
        a = row("A")
        check("A13 被拒绝后仍在原网卡抓包", (a["capture"] or {}).get("iface") == want, a["capture"])

        time.sleep(3)   # 采样行每 200ms 批量上送
        ring = probe_center.HUBS[ids["A"][0]].ring
        check("A14 抓到的采样行经探针接口回传到中心（实时页用的通道）", len(ring) > 3 and any("event: pkt" in m for _, m in ring), len(ring))

        # 换网卡
        other = names[0]
        c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": other})
        a = wait("A", lambda x: (x["capture"] or {}).get("iface") == other and x["capture"]["kind"] == "running", 12)
        check("A15 换网卡后按新网卡抓包", (a["capture"] or {}).get("iface") == other, a["capture"])
        caps = [x for x in fake_calls()[n0:] if "-i" in x]
        check("A16 换网卡后重新起了抓包进程", len(caps) >= 2, caps)

        # 停止
        c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": ""})
        a = wait("A", lambda x: x["capture_text"] == "未抓包（未选网卡）", 12)
        check("A17 中心点停止后探针停止抓包", a["capture_text"] == "未抓包（未选网卡）", a["capture_text"])
        time.sleep(1)
        check("A17b 停止后不再有新的采样行上送", (lambda before: (time.sleep(1.5), len(probe_center.HUBS[ids["A"][0]].ring) == before)[1])(len(probe_center.HUBS[ids["A"][0]].ring)))

        # 重启：中心已停止 → 回连后保持不抓
        stop("A")
        n1 = len([x for x in fake_calls() if "-i" in x])
        start("A")
        a = wait("A", lambda x: x["online"], 12)
        time.sleep(3)
        a = row("A")
        check("A19 重启后回连（沿用原探针编号）", a["online"] and a["id"] == ids["A"][0], a["id"])
        check("A20 中心已停止时，重启后不自动抓包", a["capture_text"] == "未抓包（未选网卡）" and
              len([x for x in fake_calls() if "-i" in x]) == n1, a["capture_text"])

        # 离线时选网卡 → 重启后按它抓
        c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": want})
        stop("A")
        start("A")
        a = wait("A", lambda x: (x["capture"] or {}).get("kind") == "running", 12)
        check("A21 离线时选的网卡，探针重启回连后自动开始抓包", (a["capture"] or {}).get("iface") == want, a["capture"])
        c.post("/api/probes/%s/config" % ids["A"][0], json={"iface": ""})
        wait("A", lambda x: x["capture_text"] == "未抓包（未选网卡）", 12)
        stop("A")

        # ---------- B：probe.json 预填网卡 ----------
        n2 = len(fake_calls())
        start("B", pre_iface="eth9")
        b = wait("B", lambda x: (x["capture"] or {}).get("kind") == "running", 12)
        check("P1 probe.json 预填网卡时，回连后即按预填网卡抓包", (b["capture"] or {}).get("iface") == "eth9", b["capture"])
        caps = [x for x in fake_calls()[n2:] if "-i" in x]
        check("P2 预填网卡的抓包进程参数正确", caps and caps[0][caps[0].index("-i") + 1] == "eth9", caps[:1])
        stop("B")

        # ---------- 导出 ----------
        out = Path(tempfile.mkdtemp(prefix="tp_export_"))
        pid, token = ids["A"]
        cfg = {"mode": "probe", "center": "http://192.168.0.5:5002", "probe_id": pid, "token": token,
               "iface": "", "ring_mb": 10240, "ring_files": 10, "sample_rate": 50}
        os.environ["TP_PROBE_ZIP"] = str(PORTABLE / "探针部署包.zip")
        r = c.post("/api/probes/%s/export" % pid, json={"dir": str(out), "cfg": cfg, "platform": "windows"}).get_json()
        ok = r["code"] == 0 and Path(r["data"]["exe"]).is_file() and Path(r["data"]["path"], "lib", "tshark.exe").is_file()
        check("E1 Windows 导出：网卡留空也能导出，含探针程序与 lib", ok, r)
        pc = json.loads(Path(r["data"]["path"], "probe.json").read_text(encoding="utf-8")) if ok else {}
        check("E2 Windows 导出的 probe.json 内容正确", pc.get("probe_id") == pid and pc.get("token") == token, pc)
        r = c.post("/api/probes/%s/export" % pid, json={"dir": str(out), "cfg": cfg, "platform": "linux"}).get_json()
        ok = r["code"] == 0
        d = Path(r["data"]["path"]) if ok else None
        check("E3 Linux 导出成功", ok, r)
        if d:
            names = sorted(p.name for p in d.iterdir())
            check("E4 Linux 文件夹内容齐全", names == ["probe.json", "start.sh", "tshark-live",
                                                   "tshark-probe.service", "说明.txt"], names)
            bin_eq = (d / "tshark-live").read_bytes()[:4] == b"\x7fELF" and \
                (d / "tshark-live").read_bytes() == (PORTABLE / "app" / "realtime" / "tshark-live-linux-amd64").read_bytes()
            check("E5 Linux 探针程序是 ELF 且与编译产物一致", bin_eq)
            sh = (d / "start.sh").read_text(encoding="utf-8")
            svc = (d / "tshark-probe.service").read_text(encoding="utf-8")
            check("E6 启动脚本与自启模板内容正确", sh.startswith("#!/bin/sh") and "ExecStart=/opt/tshark-probe/tshark-live" in svc
                  and "WorkingDirectory=" in svc, sh[:60])
            txt = (d / "说明.txt").read_text(encoding="utf-8")
            check("E7 说明包含装 tshark、加执行权限、回连后选网卡三步", "apt install -y tshark" in sh + txt and "chmod +x" in txt
                  and "选" in txt and "回连" in txt)
        r = c.post("/api/probes/%s/export" % pid, json={"dir": str(out), "cfg": dict(cfg, probe_id="x"), "platform": "linux"}).get_json()
        check("E8 探针编号不一致被拒绝", r["code"] == 1, r)
        r = c.post("/api/probes/%s/export" % pid, json={"dir": str(out), "cfg": cfg, "platform": "mac"}).get_json()
        check("E9 未知目标系统被拒绝", r["code"] == 1, r)
        shutil.rmtree(out, ignore_errors=True)

        # 配置窗口接口
        r = c.get("/api/probes/%s/install" % pid).get_json()
        check("W1 配置窗口接口返回网卡清单/系统/Linux 探针是否就绪", r["code"] == 0 and "ifaces" in r["data"] and
              "linux_found" in r["data"] and r["data"]["linux_found"] is True and r["data"]["os"] == "windows", r["data"])
        check("W2 配置里的网卡留空", r["data"]["cfg"]["iface"] == "", r["data"]["cfg"])

        # 旧版探针（不带新字段）心跳兼容
        r = c.post("/api/probe/hb", json={"id": pid, "token": token, "counters": {}, "clock": time.time()})
        a = row("A")
        check("O1 旧版探针的心跳（不带网卡字段）仍被接受", r.status_code == 200 and len(a["ifaces"]) == 2, (r.status_code, a["ifaces"]))

        # 同一毫秒内连建两个探针，编号不能相同（之前按毫秒时间戳编号会撞，撞了后一个的令牌覆盖前一个）
        real_time = time.time
        probe_center.time.time = lambda: 1796550000.5
        try:
            r1 = c.post("/api/probes/create", json={"name": "同毫秒1"}).get_json()
            r2 = c.post("/api/probes/create", json={"name": "同毫秒2"}).get_json()
        finally:
            probe_center.time.time = real_time
        check("N1 同一毫秒内建的两个探针编号不同", r1["data"]["id"] != r2["data"]["id"], (r1["data"]["id"], r2["data"]["id"]))
    finally:
        for tag in list(procs):
            stop(tag)
        srv.shutdown()
        shutil.rmtree(data_dir, ignore_errors=True)
        print("中心收到的回连请求与应答:", flush=True)
        for s in seen[:12]:
            print("   ", s, flush=True)
        print("探针目录文件:", sorted(p.name for p in (T / "home_A").iterdir()) if (T / "home_A").is_dir() else "-", flush=True)
        shutil.rmtree(T, ignore_errors=True)

    bad = [n for n, ok in results if not ok]
    print("\n合计 %d 项，通过 %d，失败 %d" % (len(results), len(results) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
