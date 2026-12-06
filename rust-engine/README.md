# TrafficPro-H Rust 检测引擎

只做一件事：**读 SQLite 里的 HTTP 会话，跑规则扫描，把命中写回库里**。
解析、重组、协议识别全部由 tshark（Python `traffic_engine`）负责，这里没有 pcap 解析。

## 目录

```
rust-engine/
├── Cargo.toml                  # workspace（两个 crate）
└── crates/
    ├── trafficpro-rules/       # 规则引擎：规则数据结构 + 加载 + 正则扫描
    │   └── src/{rule,store,scanner}.rs
    └── trafficpro-py/          # PyO3 绑定：scan_sqlite()
        └── src/lib.rs
```

## 对外接口

```python
import trafficpro
stats = trafficpro.scan_sqlite(
    db_path,                 # trafficpro.db
    task_id,                 # 任务 ID
    baseline_rules_path=..., # config_baseline.yaml
    rules_lib_dir=...,       # lib/*.rule
    rules_db_path=...,       # 自定义规则（rules 表）
)
# -> '{"sessions":3,"alerts":1,"elapsed_ms":68}'
```

行为：
- 先 `DELETE FROM alerts WHERE task_id=?`（重扫幂等）
- 逐条会话扫 URI / 请求头 / 请求体（文本或 hex 二进制）
- 命中写 `alerts`，同时把 `danger_count` / `dangers` 回填到 `http_sessions`（风险视图依赖）
- 规则源为空也能跑（空规则 = 0 命中）

## 构建

```bash
cd rust-engine
cargo build --release -p trafficpro-py
cp target/release/trafficpro.dll ../.venv/Lib/site-packages/trafficpro/trafficpro.pyd
```

PyO3 用 `abi3-py311`，cp311 及以上解释器通用；不需要 maturin。

## 规则

23 组 / 1366 条正则，来自三处：`config_baseline.yaml`、`lib/*.rule`（逐行正则）、SQLite `rules` 表。
正则走 Rust `regex`（RE2 语义，无回溯），不支持的写法在加载时报错。
