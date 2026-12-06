// 离线检查：index.html 内联 JS 编译 + 关键函数与事件引用完整性
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(ROOT, "webapp", "static", "index.html"), "utf-8");
// 合并所有 <script> 块（index.html 有多个：头部主题恢复 + 主逻辑），
// 只抓第一个会导致函数定义"看起来全缺失"。
const blocks = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(mm => mm[1]);
if (!blocks.length) { console.log("✗ 未找到 <script> 块"); process.exit(1); }
const js = blocks.join("\n");
let failed = 0;
const ok = (name, cond, detail) => {
  console.log((cond ? "  ✓ " : "  ✗ ") + name + (cond || !detail ? "" : "  [" + detail + "]"));
  if (!cond) failed++;
};

try {
  new Function(js);                       // 编译级检查（不执行）
  ok("JS 语法编译（" + js.split("\n").length + " 行）", true);
} catch (e) {
  ok("JS 语法编译", false, e.message);
}

const need = ["refreshTasks", "setBar", "loadSessions", "openDetail",
  "loadRules", "viewRule", "editRule", "newRule", "saveRule", "delRule", "toggleRule",
  "initPackets", "loadPackets", "pkAddCond", "pkBuildExpr", "pkApplyConds", "showPacket",
  "renderTree", "tlAll", "followStream", "extractFiles", "initRisks", "loadRisks", "rkPage",
  "gotoSession", "rkDetail", "setFindingStatus", "rescanAll", "rescanTask", "rescanRkTask", "doRescan", "delTask", "pick",
  "showPanel", "protoClass", "pkPage", "toggleRisk", "doExport", "pkPreset", "pkClearFilter"];
const defined = (fn) => new RegExp("(function|const|let|var)\\s+" + fn + "\\b").test(js);
const missing = need.filter((fn) => !defined(fn));
ok("关键函数齐全（" + need.length + " 个）", missing.length === 0, missing.join(", "));

const calls = new Set();
for (const mm of js.matchAll(/onclick="(\w+)\(/g)) calls.add(mm[1]);
for (const mm of html.matchAll(/onclick="(\w+)\(/g)) calls.add(mm[1]);
// 排除内联 JS 关键字（如 onclick="if(event.target===this)..." 的 if）
const undef = [...calls].filter((fn) => !defined(fn) && !need.includes(fn) && fn !== "if");
ok("onclick 引用均有定义（" + calls.size + " 个）", undef.length === 0, undef.join(", "));

// 危险：直接把未转义数据插入 innerHTML 的模式（人工排查辅助）
const risky = [];
if (js.includes('Object.entries(obj || {}).map(([k, v]) => k + ": " + v)')) risky.push("响应头未转义");
if (js.includes("t.name.replace(/'/g")) risky.push("任务名直插 onclick");
ok("已知 XSS 模式已消除", risky.length === 0, risky.join(", "));

console.log(failed ? "[前端静态] 失败 " + failed + " 项" : "[前端静态] 全部通过");
process.exit(failed ? 1 : 0);
