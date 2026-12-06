//! TrafficPro-H：Rust 只做「检测」的 Python 绑定。
//!
//! 解析交给 tshark（Python 侧 traffic_engine），本扩展只负责一件事：
//! 从 SQLite 读 `http_sessions`，跑规则扫描，把命中写回 `alerts`。
//!
//! 没有 pcap 解析、没有协议栈、没有 CLI —— 那些都在 tshark 那边。

use std::time::Instant;

use pyo3::prelude::*;
use rusqlite::{params, Connection};

use trafficpro_rules::{RuleStore, Scanner};

/// 从 pair_id（形如 `23.49.104.177:80->192.168.150.199:35026:1`）里取对端地址与端口。
fn peer_from_pair_id(pair_id: &str) -> (String, i64, i64) {
    let mut host = String::new();
    let mut dst_port = 0i64;
    let mut src_port = 0i64;
    let mut sides = pair_id.split("->");
    if let Some(left) = sides.next() {
        if let Some((h, p)) = left.rsplit_once(':') {
            host = h.to_string();
            dst_port = p.parse().unwrap_or(0);
        }
    }
    if let Some(right) = sides.next() {
        let right = right.rsplit_once(':').map(|(a, _)| a).unwrap_or(right);
        if let Some((_, p)) = right.rsplit_once(':') {
            src_port = p.parse().unwrap_or(0);
        }
    }
    (host, dst_port, src_port)
}

/// 把 `YYYY-MM-DD HH:MM:SS[.mmm]` 转成微秒时间戳；解析不了返回 0。
fn ts_micros(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    let fmt = if s.len() > 19 {
        "%Y-%m-%d %H:%M:%S%.f"
    } else {
        "%Y-%m-%d %H:%M:%S"
    };
    match chrono::NaiveDateTime::parse_from_str(s, fmt) {
        Ok(dt) => dt.and_utc().timestamp_micros() as f64,
        Err(_) => 0.0,
    }
}

fn sev_zh(sev: trafficpro_rules::Severity) -> &'static str {
    match sev {
        trafficpro_rules::Severity::Critical => "严重",
        trafficpro_rules::Severity::High => "高危",
        trafficpro_rules::Severity::Medium => "中危",
        trafficpro_rules::Severity::Low => "低危",
        trafficpro_rules::Severity::Info => "信息",
    }
}

fn has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let sql = format!("PRAGMA table_info({})", table);
    let mut ok = false;
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
            for name in rows.flatten() {
                if name == col {
                    ok = true;
                    break;
                }
            }
        }
    }
    ok
}

/// 扫描一个任务的全部 HTTP 会话，命中写入 alerts 表。
///
/// 返回 JSON：`{"sessions":n,"alerts":m,"elapsed_ms":t}`。
#[pyfunction]
#[pyo3(signature = (db_path, task_id, baseline_rules_path=None, rules_lib_dir=None, rules_db_path=None))]
fn scan_sqlite(
    db_path: &str,
    task_id: &str,
    baseline_rules_path: Option<String>,
    rules_lib_dir: Option<String>,
    rules_db_path: Option<String>,
) -> PyResult<String> {
    let started = Instant::now();

    let mut store = RuleStore::new();
    if let Some(p) = baseline_rules_path {
        store = store.with_baseline(p);
    }
    if let Some(d) = rules_lib_dir {
        store = store.with_lib_dir(d);
    }
    if let Some(db) = rules_db_path {
        store = store.with_db(db);
    }
    let ruleset = store.load();
    let scanner = Scanner::new(&ruleset);

    let mut conn = Connection::open(db_path)
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("打开数据库失败: {e}")))?;
    let has_hex = has_column(&conn, "http_sessions", "req_body_hex");

    // 老库（Python 版）没有 alerts 表，这里幂等补建
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT, timestamp REAL, src_ip TEXT, dst_ip TEXT,
            src_port INTEGER, dst_port INTEGER, protocol TEXT,
            rule_id TEXT, rule_name TEXT, severity TEXT, payload_snippet TEXT);
         CREATE INDEX IF NOT EXISTS idx_alerts_task ON alerts(task_id);
         CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);",
    )
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("建表失败: {e}")))?;

    let tx = conn
        .transaction()
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("开启事务失败: {e}")))?;
    tx.execute("DELETE FROM alerts WHERE task_id = ?1", params![task_id])
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("清理旧告警失败: {e}")))?;

    let sql = if has_hex {
        "SELECT id, pair_id, uri, url, method, client_ip, request_time, req_headers,
                req_body_text, req_body_binary, req_body_hex, req_body_size
         FROM http_sessions WHERE task_id = ?1"
    } else {
        "SELECT id, pair_id, uri, url, method, client_ip, request_time, req_headers,
                req_body_text, req_body_binary, '' , req_body_size
         FROM http_sessions WHERE task_id = ?1"
    };

    let mut sessions = 0i64;
    let mut alerts = 0i64;
    {
        let mut stmt = tx
            .prepare(sql)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("查询会话失败: {e}")))?;
        let mut rows = stmt
            .query(params![task_id])
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("查询会话失败: {e}")))?;

        while let Some(row) = rows
            .next()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("读取会话失败: {e}")))?
        {
            sessions += 1;
            let session_id: i64 = row.get(0).unwrap_or(0);
            let pair_id: String = row.get(1).unwrap_or_default();
            let uri: String = row.get(2).unwrap_or_default();
            let url: String = row.get(3).unwrap_or_default();
            let client_ip: String = row.get(5).unwrap_or_default();
            let request_time: String = row.get(6).unwrap_or_default();
            let headers_raw: String = row.get(7).unwrap_or_default();
            let body_text: String = row.get(8).unwrap_or_default();
            let body_binary: i64 = row.get(9).unwrap_or(0);
            let body_hex: String = row.get(10).unwrap_or_default();

            // 旧 Rust 管线的 pair_id 带 IP（ip:port->ip:port:n），tshark 管线只有 stream:pair，
            // 没有对端信息就不硬凑，端口留 0。
            let (dst_ip, dst_port, src_port) = if pair_id.contains("->") {
                peer_from_pair_id(&pair_id)
            } else {
                (String::new(), 0, 0)
            };
            let ts = ts_micros(&request_time);

            // 请求头统一小写 key 后扫描（对齐 Python 语义）
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(&headers_raw)
            {
                for (k, v) in map {
                    let val = match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    headers.push((k.to_lowercase(), val));
                }
            }
            let content_type = headers
                .iter()
                .find(|(k, _)| k == "content-type")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();

            let mut hits: Vec<trafficpro_rules::Match> = Vec::new();
            let target = if uri.is_empty() { &url } else { &uri };
            if !target.is_empty() {
                hits.extend(scanner.scan_url(target).matches);
            }
            if !headers.is_empty() {
                hits.extend(scanner.scan_headers(&headers).matches);
            }
            if !body_text.is_empty() {
                hits.extend(scanner.scan_body(body_text.as_bytes(), &content_type).matches);
            } else if body_binary != 0 && !body_hex.is_empty() {
                if let Ok(bytes) = hex::decode(body_hex.trim()) {
                    hits.extend(scanner.scan_body(&bytes, &content_type).matches);
                }
            }

            let hit_count = hits.len() as i64;
            let mut dangers_json = Vec::new();
            for m in hits {
                dangers_json.push(serde_json::json!({
                    "rule_type": m.rule_id,
                    "rule_name": m.rule_name,
                    "matched": m.matched,
                    "severity": sev_zh(m.severity),
                    "position": [m.position.0, m.position.1],
                    "context": m.context,
                }));
                tx.execute(
                    "INSERT INTO alerts (task_id,timestamp,src_ip,dst_ip,src_port,dst_port,protocol,rule_id,rule_name,severity,payload_snippet)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                    params![
                        task_id,
                        ts,
                        client_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        "HTTP",
                        m.rule_id,
                        m.rule_name,
                        m.severity.as_str(),
                        m.matched
                    ],
                )
                .map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!("写入告警失败: {e}"))
                })?;
                alerts += 1;
            }
            if hit_count > 0 {
                tx.execute(
                    "UPDATE http_sessions SET danger_count = ?1, dangers = ?2 WHERE id = ?3",
                    params![hit_count, serde_json::Value::Array(dangers_json).to_string(), session_id],
                )
                .map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!("回填会话风险失败: {e}"))
                })?;
            }
        }
    }

    tx.execute(
        "UPDATE tasks SET alerts_count = ?1 WHERE id = ?2",
        params![alerts, task_id],
    )
    .ok();
    tx.commit()
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("提交失败: {e}")))?;

    let out = serde_json::json!({
        "sessions": sessions,
        "alerts": alerts,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    });
    Ok(out.to_string())
}

#[pymodule]
fn trafficpro(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_sqlite, m)?)?;
    Ok(())
}
