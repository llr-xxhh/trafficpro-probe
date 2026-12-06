# -*- coding: utf-8 -*-
"""离线检查：规则库（规模 / .rule 展开 / 校验）+ Rust 检测连通性。

Python 侧已无扫描器，命中能力直接由 Rust 扩展 `trafficpro.scan_sqlite()` 验证。
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import ROOT, Checker  # noqa: E402
from traffic_engine.rules import RuleStore  # noqa: E402
from traffic_engine.storage import get_storage  # noqa: E402


def _seed(tmp: Path) -> str:
    st = get_storage("sqlite", db_path=tmp)
    st.begin_task("t_scan", "scan", "scan.pcap")
    rows = [
        ("0:1", "/download.jsp?f=../../../../etc/passwd", "GET", "", 0),
        ("1:1", "/index.php?id=1%20UNION%20SELECT%20password%20FROM%20admin--", "GET", "", 0),
        ("2:1", "/normal/static/logo.png?id=42", "GET", "", 0),
    ]
    for pair_id, uri, method, body, size in rows:
        st.conn.execute(
            "INSERT INTO http_sessions (task_id,pair_id,uri,url,method,client_ip,req_headers,"
            "req_body_text,req_body_size,req_body_binary,danger_count) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,0)",
            ("t_scan", pair_id, uri, "", method, "10.0.0.1", "{}", body, size, 0),
        )
    st.commit()
    return "t_scan"


def _seed_normal(tmp: Path):
    st = get_storage("sqlite", db_path=tmp)
    st.begin_task("t_normal", "normal", "normal.pcap")
    st.conn.execute(
        "INSERT INTO http_sessions (task_id,pair_id,uri,url,method,client_ip,req_headers,"
        "req_body_text,req_body_size,req_body_binary,danger_count) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,0)",
        ("t_normal", "9:1", "/normal/static/logo.png?id=42", "", "GET", "10.0.0.2", "{}", "", 0, 0),
    )
    st.commit()


def main():
    c = Checker("规则库")
    st = get_storage("sqlite", db_path=str(ROOT / "data" / "trafficpro.db"))
    rs = RuleStore(st.conn)
    rules = rs.list_rules()
    total = sum(len(r["rules"]) for r in rules)
    c.ok("规则组数 ≥ 20", len(rules) >= 20, f"实际 {len(rules)}")
    c.ok("正则总数 ≥ 1300", total >= 1300, f"实际 {total}")

    ids = {r["rule_id"]: r for r in rules}
    lfi = ids.get("directory_traversal_attack_FromFile")
    ps = ids.get("windows_powershell_commands_check")
    c.ok(".rule 文件已展开（lfi > 1000 条）", bool(lfi) and len(lfi["rules"]) > 1000,
         f"实际 {len(lfi['rules']) if lfi else '缺组'}")
    c.ok("powershell 规则已展开（> 200 条）", bool(ps) and len(ps["rules"]) > 200,
         f"实际 {len(ps['rules']) if ps else '缺组'}")
    c.ok("规则本身不含 .rule 引用残留",
         not any(isinstance(x, str) and x.endswith(".rule") for r in rules for x in r["rules"]))

    v = rs.validate_all()
    c.ok("全部正则可编译", not v["bad"], f"异常 {len(v['bad'])} 条")

    # ---- 检测能力：走 Rust 扩展 ----
    import trafficpro
    tmp = Path(tempfile.mkdtemp()) / "scan.db"
    tid = _seed(tmp)
    out = json.loads(trafficpro.scan_sqlite(
        str(tmp), tid,
        baseline_rules_path=str(ROOT / "config_baseline.yaml"),
        rules_lib_dir=str(ROOT / "lib"),
        rules_db_path=str(tmp),
    ))
    # 两个攻击会话共 4 处命中（穿越 URL 里 2 个 /../、SQLi 里 2 段），正常会话 0 命中
    c.ok("Rust 扫描命中 4 处", out["alerts"] == 4, str(out))
    _seed_normal(tmp)
    plain = json.loads(trafficpro.scan_sqlite(
        str(tmp), "t_normal",
        baseline_rules_path=str(ROOT / "config_baseline.yaml"),
        rules_lib_dir=str(ROOT / "lib"),
        rules_db_path=str(tmp),
    ))
    c.ok("正常会话零误报", plain["alerts"] == 0, str(plain))

    c.ok("扫描覆盖全部会话", out["sessions"] == 3, str(out))
    return c.done()


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
