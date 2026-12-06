// 探针管理表 + 配置窗口的界面逻辑测试（假 DOM，不起浏览器）
// 运行：node tests/probe_ui_test.js   （可用环境变量 TP_PORTABLE 指定别的便携版目录）
const fs = require("fs"), vm = require("vm"), path = require("path");
const portable = process.env.TP_PORTABLE || path.join(__dirname, "..", "..", "TrafficPro-H探针版-便携版");
const html = fs.readFileSync(path.join(portable, "app", "webapp", "static", "index.html"), "utf8");
const a = html.indexOf("async function rtLoadProbes() {"), b = html.indexOf("async function rtDetail(");
if (a < 0 || b < 0) throw new Error("没找到探针管理相关函数区间");
// 数据维护那几个函数在文件更靠前的位置（fmtMB ... showPanel 之前），单独切一段拼进来
const m1 = html.indexOf("function fmtMB(n) {"), m2 = html.indexOf("function showPanel(id, el) {");
if (m1 < 0 || m2 < 0) throw new Error("没找到数据维护相关函数区间");
const src = html.slice(m1, m2) + "\n" + html.slice(a, b);

const els = {};
function el(id) {
  if (!els[id]) els[id] = { id, value: "", innerHTML: "", textContent: "", style: {}, children: [],
    classList: { add() {} }, appendChild() {}, remove() { delete els[id]; },
    get parentElement() { return el("_parent"); } };
  return els[id];
}
const calls = [];
let canned = {};
function route(url, opts) {
  calls.push({ url, body: opts && opts.body ? JSON.parse(opts.body) : null });
  if (url === "/api/probes") return listResp;
  for (const [k, v] of Object.entries(canned)) if (url.includes(k)) return v;
  throw new Error("没有预设的应答: " + url);
}
let listResp = { code: 0, data: [] };
const ctx = { $: el, document: { activeElement: null, createElement: () => el("_new"), body: { appendChild() {} } },
  window: null, fetch: async (url, opts) => ({ json: async () => route(url, opts) }), console,
  setTimeout, clearTimeout, setInterval, clearInterval, rtCurProbe: "",
  esc: s => String(s === null || s === undefined ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"),
  prompt: () => "新探针", confirm: () => true, alert: m => { throw new Error("alert: " + m); } };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(src, ctx);

const res = [];
const check = (n, ok, d) => { res.push(ok); console.log((ok ? "PASS  " : "FAIL  ") + n + (ok ? "" : "   <- " + String(d).slice(0, 200))); };
const NAME = String.raw`\Device\NPF_{11DD3C2A-9C0E-4E2E-9A9F-2F3E6E5A4B3C}`;
const OTHER = String.raw`\Device\NPF_{CC840F01-841D-4B45-A4F5-EF3E806B89AC}`;
const probes = [
  { id: "p1", name: "站点A", online: true, status: "online", os: "windows", iface: NAME, ifaces: [
      { name: OTHER, desc: "以太网", ips: "" },
      { name: NAME, desc: "WLAN", ips: "" }],
    capture: { kind: "running", iface: NAME, msg: "" }, capture_text: "抓包中 · " + NAME, cover_first: 0, cover_last: 0 },
  { id: "p2", name: "站点B", online: false, status: "offline", os: "linux", iface: "", ifaces: [], ifaces_err: "",
    capture: {}, capture_text: "未抓包（未选网卡）", cover_first: 0, cover_last: 0 },
  { id: "p3", name: "站点C", online: true, status: "online", os: "linux", iface: "eth0", ifaces: [
      { name: "eth0", desc: "Up, Running", ips: "192.168.1.20, 10.0.0.5" }, { name: "lo", desc: "Up, Running, Loopback", ips: "127.0.0.1" }],
    capture: { kind: "error", iface: "eth0", msg: "没有抓包权限" }, capture_text: "抓包出错：没有抓包权限", cover_first: 0, cover_last: 0 },
  { id: "p4", name: "旧后端字段缺失", online: true },   // 中心没重启时字段不全, 界面不能报错
];
(async () => {
  listResp = { code: 0, data: probes };
  await ctx.rtLoadProbes();
  const t = el("probeTbl").innerHTML;
  const optOf = (n) => { const m = t.match(new RegExp('<option value="' + n.replace(/[\\{}]/g, "\\$&") + '"[^>]*>')); return m ? m[0] : ""; };
  check("T1 表格渲染出 4 行", (t.match(/<tr>/g) || []).length === 4, t.length);
  check("T2 抓包中的探针显示「抓包中」且为绿色", t.includes("抓包中 · " + NAME) && t.includes("color:#9ece6a"), t.slice(0, 300));
  check("T3 正在抓的网卡在下拉框里是选中项，另一块不是", optOf(NAME).includes("selected") && !optOf(OTHER).includes("selected"), optOf(NAME) + " | " + optOf(OTHER));
  check("T4 正在抓或已选网卡的探针显示「停止」按钮", t.includes(`probeStop('p1')`) && t.includes(`probeStop('p3')`));
  check("T5 没选网卡的探针不显示「停止」、没清单时不显示「开始」", !t.includes(`probeStop('p2')`) && !t.includes(`probeStart('p2')`));
  check("T6 有网卡清单的探针显示「开始」按钮", t.includes(`probeStart('p1')`) && t.includes(`probeStart('p3')`));
  check("T7 Linux 网卡带 IP 显示", t.includes("192.168.1.20, 10.0.0.5"));
  check("T8 抓包出错显示红色", t.includes("抓包出错：没有抓包权限") && t.includes("color:#f7768e"));
  check("T9 离线探针提示「上线后列出网卡」", t.includes("上线后列出网卡"));
  check("T10 系统列显示 windows / linux", t.includes(">windows<") && t.includes(">linux<"));
  check("T11 字段缺失的旧数据不报错、显示「未抓包」", t.includes(">未抓包<"), t.slice(-300));
  check("T11b Windows 网卡名在属性里保持原样", t.includes(`<option value="${NAME}"`), "");

  // 下拉框获得焦点时不重画
  ctx.document.activeElement = { id: "pcap-sel-p1" };
  el("probeTbl").innerHTML = "KEEP";
  await ctx.rtLoadProbes();
  check("T12 操作下拉框期间表格不被刷新冲掉", el("probeTbl").innerHTML === "KEEP");
  ctx.document.activeElement = null;

  // 开始 / 停止
  canned["/config"] = { code: 0, data: { online: true, iface: NAME } };
  el("pcap-sel-p1").value = NAME;
  calls.length = 0;
  await ctx.probeStart("p1");
  let c = calls.find(x => x.url.includes("/config"));
  check("T13 点「开始」向后端下发选中的网卡（反斜杠原样）", c && c.body.iface === NAME, JSON.stringify(c));
  check("T14 提示已下发", el("rt-msg").textContent.includes("已下发"), el("rt-msg").textContent);
  calls.length = 0;
  await ctx.probeStop("p1");
  c = calls.find(x => x.url.includes("/config"));
  check("T15 点「停止」下发空网卡", c && c.body.iface === "", JSON.stringify(c));
  check("T16 提示已停止", el("rt-msg").textContent === "已停止抓包", el("rt-msg").textContent);
  canned["/config"] = { code: 1, msg: "网卡 X 不在该探针上报的清单里，请从清单中选择" };
  calls.length = 0;
  await ctx.probeStart("p1");
  check("T17 后端拒绝时把原因显示出来", el("rt-msg").textContent.includes("不在该探针上报的清单里"), el("rt-msg").textContent);
  canned["/config"] = { code: 0, data: { online: false, iface: "eth0" } };
  el("pcap-sel-p3").value = "eth0";
  calls.length = 0;
  await ctx.probeStart("p3");
  check("T18 探针离线时提示「上线后生效」", el("rt-msg").textContent === "已记下网卡，探针上线后生效", el("rt-msg").textContent);

  // 配置窗口
  const install = { code: 0, data: { name: "站点A", cfg: { center: "http://192.168.0.5:5002", probe_id: "p1", token: "T",
      iface: "", ring_mb: 10240, ring_files: 10, sample_rate: 50 }, ips: ["192.168.0.5"], has_token: true,
      default_dir: String.raw`D:\探针`, zip_found: true, linux_found: true, os: "windows", ifaces: probes[0].ifaces,
      ifaces_err: "", capture_text: "抓包中", online: true } };
  canned["/install"] = install;
  await ctx.probeCfgOpen("p1");
  let ov = el("probeCfgOverlay").innerHTML;
  check("C1 配置窗口有目标系统选择（Windows / Linux）", ov.includes('id="pc-os"') && ov.includes(">Windows<") && ov.includes(">Linux<"));
  check("C2 列出探针上报的网卡", ov.includes("探针上报的网卡") && ov.includes("<b>以太网</b>") && ov.includes("<b>WLAN</b>"));
  el("pc-os").value = "linux"; ctx.probeCfgOs();
  check("C5 选 Linux 后提示对应内容", el("pc-os-tip").textContent.includes("Linux") && el("pc-os-help").innerHTML.includes("apt install -y tshark"), el("pc-os-tip").textContent);
  el("pc-os").value = "windows"; ctx.probeCfgOs();
  check("C6 选 Windows 后提示 Npcap", el("pc-os-help").innerHTML.includes("Npcap"));
  check("C4 有「刷新」按钮", ov.includes(">刷新<"));

  // 按钮上的点击代码：浏览器会先把属性值里的 &quot; 还原成 "，再当脚本执行。按这个流程走一遍，看下发的是否原样
  canned["/config"] = { code: 0, data: { online: true, iface: NAME } };
  const m2 = ov.match(/<button class="mini [^"]*" onclick='(probePick\(.*?\))'>用这块网卡/g) || [];
  check("C3a 每块网卡各有一个「用这块网卡」按钮", m2.length === 2, m2.length);
  const decoded = m2.length ? m2[1].replace(/^.*onclick='/, "").replace(/'>用这块网卡$/, "").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&") : "";
  check("C3b 点击代码里的网卡名带转义的反斜杠", decoded.includes('"\\\\Device\\\\NPF_'), decoded);
  calls.length = 0;
  if (m2.length) vm.runInContext(decoded, ctx);   // 等价于浏览器点击第二块网卡的按钮
  await new Promise(r => setTimeout(r, 1400));     // probePick 下发后 1.2 秒重开窗口
  c = calls.filter(x => x.url.includes("/config"));
  check("C3c 点击「用这块网卡」后下发的网卡名与上报的一字不差", c.length === 1 && c[0].body.iface === NAME, JSON.stringify(c));
  check("C3d 点击后输入框同步填入该网卡", el("pc-iface").value === NAME, el("pc-iface").value);

  // 导出：Linux / Windows
  el("pc-dir").value = String.raw`D:\探针`;
  el("pc-os").value = "linux";
  canned["/export"] = { code: 0, data: { path: String.raw`D:\探针\站点A-linux`, exe: "start.sh", platform: "linux" } };
  calls.length = 0;
  await ctx.probeCfgExport();
  let e = calls.find(x => x.url.includes("/export"));
  check("E1 选 Linux 时导出请求带 platform=linux，网卡按输入框原样", e && e.body.platform === "linux" && e.body.cfg.iface === NAME, JSON.stringify(e));
  check("E2 Linux 导出成功的提示", el("pc-msg").textContent.includes("Linux"), el("pc-msg").textContent);
  el("pc-os").value = "windows";
  canned["/export"] = { code: 0, data: { path: "x", exe: "y", platform: "windows" } };
  calls.length = 0;
  await ctx.probeCfgExport();
  e = calls.find(x => x.url.includes("/export"));
  check("E3 选 Windows 时导出请求带 platform=windows", e && e.body.platform === "windows", JSON.stringify(e));

  // 探针未上线 / 取清单失败 / 没有新字段
  canned["/install"] = { code: 0, data: Object.assign({}, install.data, { online: false, ifaces: [], os: "" }) };
  await ctx.probeCfgOpen("p1");
  ov = el("probeCfgOverlay").innerHTML;
  check("C9 探针未上线时说明要先放到目标机运行", ov.includes("探针还没有上线"), "");
  check("C10 没上报系统时默认选 Windows", el("pc-os").value === "windows");
  canned["/install"] = { code: 0, data: Object.assign({}, install.data, { ifaces: [], ifaces_err: "没有抓包权限：需要 root" }) };
  await ctx.probeCfgOpen("p1");
  ov = el("probeCfgOverlay").innerHTML;
  check("C11 取网卡清单失败时显示原因", ov.includes("探针列出网卡失败：没有抓包权限"), "");
  canned["/install"] = { code: 0, data: { name: "旧", cfg: { center: "http://x:1", probe_id: "p1", token: "T", iface: "", ring_mb: 10240 }, ips: [], default_dir: "D:\\x" } };
  let threw = null;
  try { await ctx.probeCfgOpen("p1"); } catch (x) { threw = x; }
  ov = el("probeCfgOverlay").innerHTML;
  check("C12 中心没重启（接口缺新字段）时配置窗口仍能打开", !threw && ov.includes('id="pc-os"'), threw);
  check("C13 缺字段时提示找不到部署包与 Linux 探针程序", ov.includes("找不到「探针部署包.zip」") && ov.includes("找不到 Linux 探针程序"), "");

  // 数据维护面板
  canned["/api/maint/status"] = { code: 0, data: { log_bytes: 2048, shard_bytes: 3 * 1048576, shard_count: 4,
    db_bytes: 2147483648, tasks: 7, sessions: 120, findings: 9 } };
  await ctx.loadMaint();
  const mt = el("maint-tbl").innerHTML;
  check("N1 维护表列出日志/分片/任务/数据库四项",
    ["运行日志", "探针分片", "任务 / 会话", "数据库文件"].every(k => mt.includes(k)), mt.slice(0, 120));
  check("N2 体积按 MB/GB 格式化", mt.includes("2.00 GB") && mt.includes("3.0 MB"), mt.slice(0, 160));
  canned["/api/maint/clean"] = { code: 0, data: { logs: 0, shards: 3, tasks: 0, sessions: 0,
    freed: 3 * 1048576 + 2048, skipped: 0, vacuum: false } };
  calls.length = 0;
  await ctx.maintClean({ shards_days: 7 }, "删除 7 天前的分片");
  const mc = calls.find(x => x.url.includes("/api/maint/clean"));
  check("N3 清理请求只带所选范围", mc && mc.body.shards_days === 7 && !("logs" in mc.body), JSON.stringify(mc && mc.body));
  check("N4 结果提示删了分片并显示释放量", el("maint-msg").textContent.includes("删分片 3 个")
    && el("maint-msg").textContent.includes("释放"), el("maint-msg").textContent);
  canned["/api/maint/clean"] = { code: 0, data: { logs: 0, shards: 0, tasks: 0, sessions: 0, freed: 0,
    skipped: 0, vacuum: true, db_before: 2291179520, db_after: 229376 } };
  await ctx.maintClean({ vacuum: true }, "压缩数据库");
  check("N5 压缩结果给出前后大小", el("maint-msg").textContent.includes("2.13 GB")
    && el("maint-msg").textContent.includes("0.22 MB"), el("maint-msg").textContent);

  const bad = res.filter(x => !x).length;
  console.log("\n合计 %d 项，通过 %d，失败 %d", res.length, res.length - bad, bad);
  process.exit(bad ? 1 : 0);
})().catch(e => { console.error("测试脚本自身出错:", e); process.exit(2); });
