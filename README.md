# 流量分析专项平台（TrafficPro-H加强：tshark 解析 + Rust 检测 + Go 实时抓包）

> 这一版的分工：**解析全部交给 tshark**（Python `traffic_engine`），
> **规则检测全部在 Rust**（`trafficpro.scan_sqlite()`，只读 SQLite 会话表、写 alerts）。
> 原先 Rust 里的 pcap 解析 / 协议栈 / TCP 重组已删除。

> 从 TrafficWeb（流量安全分析平台）中摘出的流量分析引擎 + 一体化 Web 界面。
> 引擎零框架依赖，Web / CLI 只是它的消费者；全链路离线可用（自带 tshark，免装 Wireshark）。

## 能力一览

| 模块 | 能力 |
|---|---|
| 解析流量 | pcap 上传（真实进度条）→ tshark 流式解析 → HTTP 会话配对落库；任务管理（查看 / 删除 + VACUUM / 单任务与全量重扫） |
| 会话明细 | HTTP 会话分页、关键词过滤、只看风险、导出明文 txt、完整请求/响应 + 命中规则 |
| 风险检测 | 规则命中逐条列出、严重度排序/过滤/分页、点击回看会话、页内重扫 |
| 规则库 | 23 组 / 1366 条正则（含 1090 条 LFI、253 条 PowerShell FromFile 规则），可查看/编辑/删除/启停/新建 |
| 数据包 | 全协议 Wireshark 式浏览：中文条件构造器 + 原生过滤器、协议树、字节视图、流追踪（双向对话）、文件提取（61 条签名） |
| 实时抓包 | Go 采集端（sidecar）：网卡实时 / pcap 变速回放，SSE 滚包 + 点击看协议树/hex；环形落盘封顶不炸内存；「保存并分析」一键送入现有解析检测流水线 |

检测覆盖面：URI / 请求头 / 文本 body（form·json·xml·multipart）/ **二进制 body**（文件头、UTF-16、hex 扫描）。

## 目录

```
TrafficPro/
├── cli.py                      命令行入口（analyze / tasks / show / export）
├── config_baseline.yaml        基线规则（safety_testing，23 组）+ 文件签名表
├── traffic_engine/             引擎（零框架依赖）
│   ├── tshark.py               tshark 定位 / 命令构建（字段契约）
│   ├── engine.py               编排：解析→配对→扫描→落库（含进度回调）
│   ├── capture.py              输入源：pcap 文件（实时抓包预留）
│   ├── enrich.py               body 解码 / IP 归属（ip2region 离线）
│   ├── packets.py              数据包浏览器（列表 / 树 / hex / 流追踪 / 提取数据源）
│   ├── protocols/http.py       HTTP 协议插件（keep-alive 配对状态机）
│   ├── rules/                  规则库（store 存储 / scanner 扫描引擎 / pipeline 管线 / extract 文件提取）
│   └── storage/sqlite_store.py SQLite 存储适配器
├── webapp/                     Flask 薄壳 + 单文件 SPA（static/index.html）
│   └── realtime.py             实时抓包 sidecar 管理（按需拉起 / 随主进程退出）
├── realtime/                   Go 采集端（main.go + tshark-live.exe，SSE 推流 / 环形落盘 / 详情回读 / 快照合并）
├── tests/                      测试套件（run_all.py 一键回归）
├── lib/                        便携 tshark + ip2region + .rule 规则文件
└── data/                       SQLite 库 / 上传的 pcap / 提取出的文件
```

## 快速开始

```bash
# Web 界面（推荐）
双击 start_web.bat            # launcher 自动选空闲端口(5002-5040)，可与原版 TrafficPro-H 双开
双击 stop_web.bat             # 只停本项目进程

# 命令行
python cli.py analyze <文件.pcap>
python cli.py tasks
python cli.py show <task_id> --limit 20
python cli.py export <task_id> -o out.txt
```

## 实时抓包（Go sidecar）

三语言分工：Python 统计/行为分析，Rust 签名匹配，Go 实时采集。采集端是独立进程
（`realtime/tshark-live.exe`），由 `webapp/realtime.py` 按需拉起、随主进程退出，不做 FFI/DLL 注入。

内存安全（长跑不炸）：
- 原始包由 tshark `-w -F pcap -b filesize:102400 -b files:10` 环形落盘（默认 100MB×10=1GB 封顶自动滚动），采集进程内存不攒包；
- SSE 慢客户端直接丢帧，不阻塞采集；前端表格 2000 行上限；
- 点击包详情按时间戳回读磁盘现解析（`-c 1`），快照合并为流式拷贝。

使用：左侧「实时抓包」页签 → 选网卡（或回放 pcap + 倍速）→ 开始 → 滚包/过滤/暂停/点包看详情
→「保存并分析」把当前缓冲合并成快照，走现有 tshark 解析 + Rust 检测，任务出现在解析流量/会话明细。

注意：
- 网卡实时抓包依赖 dumpcap + Npcap/WinPcap。便携 lib/ 只有 tshark 没有 dumpcap 时，
  sidecar 自动改用系统完整 Wireshark（`Program Files\Wireshark`）；两者都没有则只能回放/分析。
- 缓冲目录 `data/live/`，新会话自动清上一轮分片；快照文件 `snapshot_*.pcap` 可手动清理。
- 重新编译采集端：`cd realtime && go build -ldflags "-s -w -H windowsgui" -o tshark-live.exe .`

## 测试

```bash
# 在项目根目录（用项目 Python 环境）
python tests/run_all.py            # 离线层 + 在线层（服务未启动自动跳过在线层）
python tests/run_all.py --offline  # 仅离线：规则库 / 请求体扫描 / 过滤器语法 / 前端 JS 静态检查
```

- 离线层：不需要服务，数十秒内跑完，改代码后先跑这层
- 在线层：需 `webapp/app.py` 运行；覆盖全 API 冒烟与一键重扫（会创建并清理临时任务）

## 数据与存储

- 默认 SQLite（零部署）：`data/trafficpro.db`，三张表 `tasks` / `http_sessions` / `rules`
- 规则以展开后的正则存库（`.rule` 文件仅首次灌库时读取），基线规则可编辑但 YAML 原文件永不改写
- 存储层为适配器接口，切 MySQL 只需新增 `storage/mysql_store.py`

## 拷贝到其他电脑

整个文件夹直接复制即可（建议连 `data/` 一起拷，历史任务和规则配置都在里面）：

1. **目标机要求**：Windows x64（tshark 便携版自带，免装 Wireshark）+ 已安装 Python 3.8+
2. 双击 **`setup_portable.bat`**（一次性，需联网）：自动在项目内建 `.venv` 并装依赖
3. 双击 **`start_web.bat`** 启动——它会优先使用项目内 `.venv`，找不到才退回系统 Python

注意：`.venv` 不建议跨机复制（venv 绑定本机 Python 安装），新机器上重新跑一次 setup 即可；
若想连 Python 都免安装，可把便携版 Python（embeddable package）解压进项目后自行调整 start_web.bat。

## 图标与快捷方式

- `TrafficPro.ico` / `TrafficPro.png`：项目图标（深橄榄底 + 青绿汇聚流，配色与界面一致），生成脚本在 `scripts/gen_icon.py`
- 双击 **`create_shortcut.bat`**：在桌面创建带图标的快捷方式（指向 start_web.bat，新机器拷贝后可再建一个）

## 与 TrafficWeb 的关系

- TrafficWeb：完整平台（检测/报告/AI/多用户），保持不动
- TrafficPro：流量分析引擎的专项深化，稳定后可反哺 TrafficWeb（引擎包直接替换其 parse_pipeline）

## 探针（远程采集端）

中心在「实时页 → 探针管理」里下发抓包任务；探针是独立的 Go 程序，Windows / Linux 同一份源码。

- 源码 `realtime/`：纯标准库，抓包调用 `tshark` 子进程。
  - Windows：`go build -trimpath -ldflags "-s -w -H windowsgui" -o tshark-live.exe .`（GUI 子系统，双击不弹黑窗）
  - Linux：`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o tshark-live-linux-amd64 .`
- 握手：先回连中心 → 心跳上报网卡清单 → 中心选定网卡后才开始抓包；空网卡表示停止。
- 分片：中心按 5 分钟 / 32MB 的粒度（`TP_SHARD_SEC` / `TP_SHARD_MB` 可调）下发 `pull`，探针把环形缓冲合并成一片回传。
- 抓包进程按进程组管理：Linux 下 tshark 会再拉 `dumpcap`，停止或重起时整组结束；tshark 意外退出自动重起并按需回传缓存。
- 中心侧实现 `webapp/probe_center.py`；目标机需要 Npcap（Windows）或 `tshark`（Linux）。
- 测试：`tests/probe_flow_test.py`（真实探针 + 假 tshark，45 项）、`tests/probe_ui_test.js`（界面逻辑，36 项）。

## 仓库结构

| 目录 | 内容 |
|---|---|
| `webapp/` | Flask 中心 + 前端（`static/index.html` 单页） |
| `traffic_engine/` | tshark 解析与会话配对 |
| `rust-engine/` | 规则检测（Rust，读 SQLite 写 alerts） |
| `realtime/` | Go 探针源码 |
| `tests/` | 探针端到端与界面逻辑测试 |
| `docs/` | 设计与实施说明 |
| `data/lists|rules|intel` | 内置规则与情报清单（运行时库、抓包分片不入库） |
| `部署包/安装说明.txt` | 探针部署提示（tshark 依赖与 exe 由构建/拷贝得到，不入库） |

被忽略的运行产物：`data/trafficpro.db*`、`data/probes/`、`lib/`（随包 tshark 120MB）、`realtime/tshark-live*`、`*.zip`、`.venv/`。

## 便携版与源码的对应

平时运行的是便携版（`TrafficPro-H探针版-便携版\`）：**同一份代码 + 一份 Python 运行时 + tshark 依赖 + 抓包数据**。
便携版目录 304MB，其中本项目代码不到 1MB，其余都是运行时和产物，所以仓库只收源码，二进制按需编译。

| 便携版里的位置 | 来自 | 是否入库 |
|---|---|---|
| `app\webapp\`、`app\traffic_engine\`、`app\docs\` | 仓库 `webapp\`、`traffic_engine\`、`docs\` | 是（中心端以便携版为准，改完同步回仓库） |
| `app\launcher.py`、`config_baseline.yaml`、`detectors.yaml` | 仓库根同名文件 | 是 |
| `app\realtime\tshark-live.exe`、`tshark-live-linux-amd64` | 由 `realtime\` 源码编译 | 否（`go build`） |
| `app\lib\` | Wireshark / tshark 全套，约 121MB | 否 |
| `runtime\python\` | 便携版 Python，约 52MB | 否 |
| `app\data\` | 会话库与探针分片 | 否 |
| `探针部署包.zip` | 由 `部署包\` 打包 | 否 |
| `启动.bat`、`启动.vbs`、`停止.bat`、`便携说明.txt` | 便携版入口 | 是（入口脚本依赖上面的 `runtime\` 与 `app\` 布局） |

从仓库重建便携版：拷入 `runtime\python\`，把 Wireshark 的 tshark/dumpcap 放进 `app\lib\`，在 `realtime\`
编译两版探针放进 `app\realtime\`，再把 `webapp\`、`traffic_engine\` 等按上表拷到 `app\` 下。

## 从仓库拉取后怎么跑

仓库只含源码，缺三样运行依赖，按顺序补齐（Windows）：

1. **Python 3.11+**：`trafficpro.pyd` 用 `abi3-py311` 编译，3.11 及以上通用。

   ```
   python -m venv .venv
   .venv\Scripts\python -m pip install -r requirements.txt
   ```

2. **tshark**：装 Wireshark（默认装在 `C:/Program Files\Wireshark`，代码会自动找），
   或把 `tshark.exe`、`dumpcap.exe` 和同目录的 dll 一起拷进 `lib\`。解析、抓包都靠它。

3. **Rust 检测扩展**：仓库根 `trafficpro\trafficpro.pyd` 是预编译好的 Windows x64 版本（CPython 3.11+）。
   改规则引擎后重建：

   ```
   cd rust-engine
   cargo build --release -p trafficpro-py
   copy target\release\trafficpro.dll ..\trafficpro\trafficpro.pyd
   ```

   非 Windows 平台需要在目标平台自行 `cargo build`（PyO3 abi3，源码可直接编）。

启动：

- 浏览器模式：`.venv\Scripts\python webapp\app.py`
- 桌面窗口：`start_web.bat`，或 `.venv\Scripts\python launcher.py`
- 首次启动自动建 `data\trafficpro.db`；规则在 `data\rules\`、`lib\*.rule` 和 `config_baseline.yaml`

探针（可选，只有需要远程抓包时才编）：

```
cd realtime
go build -trimpath -ldflags "-s -w -H windowsgui" -o tshark-live.exe .
```

目标机还需 Npcap（Windows）或 `tshark`（Linux）；Linux 版编译命令见上面「探针」一节。

## 数据维护接口

日志、探针分片、旧任务都会长，界面上有「数据维护」页，也可以直接调接口：

- `GET /api/maint/status`：返回日志大小、分片数量与体积、数据库大小（含 WAL）、任务 / 会话 / 命中条数。
- `POST /api/maint/clean`：按范围清理，返回释放字节与各项计数。

```json
{"logs": true}                  // 清空 data\web.log
{"shards_days": 7}              // 删 7 天前的探针分片；0 = 全部
{"tasks_days": 7}               // 删 7 天前的任务，连带会话 / 告警 / 上传的 pcap；0 = 全部
{"vacuum": true}                // 压缩数据库，真正回收磁盘
```

正在被解析占用的分片会跳过并计入 `skipped`，下次再清即可。这两个接口和其他管理接口一样只允许中心本机访问。
