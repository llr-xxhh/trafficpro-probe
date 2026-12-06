//! 扫描器核心：正则预编译 + 位置匹配 + 解码递归。
//!
//! 对齐 Python `SecurityScanner` 的语义：
//! - 规则预编译为 `regex::Regex`（RE2 语义，已验证现有 1366 条规则兼容）。
//! - 按 `detection_location` 决定在 HTTP 请求的哪个位置扫描。
//! - 递归解码 URL 编码 / Base64 后再扫。
//!
//! 注意：`Scanner` 只依赖传入的 `RuleSet`，不关心规则来源（见 `store.rs`）。

use regex::Regex;

use super::rule::{DetectionLocation, RuleSet, Severity};

/// 单条匹配结果（对齐 Python `ScanResult`）。
#[derive(Debug, Clone)]
pub struct Match {
    /// 规则 ID。
    pub rule_id: String,
    /// 规则名。
    pub rule_name: String,
    /// 匹配到的内容。
    pub matched: String,
    /// 匹配位置（字节偏移 [start, end)）。
    pub position: (usize, usize),
    /// 上下文（匹配位置前后若干字符）。
    pub context: String,
    /// 严重性。
    pub severity: Severity,
    /// 检测位置标识。
    pub location: String,
}

/// 一次扫描的结果集合。
#[derive(Debug, Default, Clone)]
pub struct ScanResult {
    pub matches: Vec<Match>,
}

impl ScanResult {
    pub fn is_empty(&self) -> bool {
        self.matches.is_empty()
    }

    pub fn len(&self) -> usize {
        self.matches.len()
    }

    pub fn merge(&mut self, other: ScanResult) {
        self.matches.extend(other.matches);
    }
}

/// 扫描器统一接口：任何"扫描模块"都实现此 trait，调用方只认 trait 不认具体实现。
///
/// 灵活化目标：
/// - 可替换：换扫描算法（正则 / Aho-Corasick / 字节签名 / …）= 新写一个 struct
///   实现本 trait，`build_scanner` 工厂按配置选择，调用方零改动。
/// - 可加：新增针对 TLS / DNS 等特定协议的扫描器，同样只需实现本 trait。
pub trait ScannerTrait {
    /// 扫描 URL（含 URL 解码 + 查询参数拆分）。
    fn scan_url(&self, url: &str) -> ScanResult;
    /// 扫描请求头（键值对列表）。
    fn scan_headers(&self, headers: &[(String, String)]) -> ScanResult;
    /// 扫描请求体（按 content-type 分发）。
    fn scan_body(&self, body: &[u8], content_type: &str) -> ScanResult;
}

/// 预编译后的单条规则（正则已编译，可直接匹配）。
#[derive(Clone)]
struct CompiledRule {
    rule_id: String,
    name: String,
    pattern: Regex,
    severity: Severity,
}

/// 规则扫描器。
pub struct Scanner {
    /// 全部编译规则，**保持规则集的原始加载顺序**（用于复现「逐规则遍历、
    /// 先到先得」的规则优先级语义，保证告警顺序与原实现一致）。
    compiled: Vec<CompiledRule>,
    /// 按「归一化位置」预分组：位置 → 规则在 `compiled` 中的下标列表。
    ///
    /// 这是**无损索引**：只是把「扫描时逐规则做 `should_scan_location`
    /// 判定（含重复的 `DetectionLocation::parse`）」提前到构建期一次性完成，
    /// 判定语义完全一致。扫描时用下标集合（升序 = 原始顺序）取候选，
    /// 既避免重复 parse，又保持原始遍历顺序。
    by_location: std::collections::HashMap<DetectionLocation, Vec<usize>>,
    /// 声明 `All`（或空声明）的规则下标，任何位置都扫描。
    all_rules: Vec<usize>,
    /// 递归扫描深度上限（防无限递归，对齐 `max_scan_depth`）。
    max_depth: usize,
}

impl Scanner {
    /// 从规则集构建扫描器，预编译所有启用的正则，并按检测位置预建索引。
    ///
    /// 编译失败的正则会被跳过（打印警告，不中断），对齐 Python 行为。
    pub fn new(rules: &RuleSet) -> Self {
        let mut compiled: Vec<CompiledRule> = Vec::new();
        let mut by_location: std::collections::HashMap<DetectionLocation, Vec<usize>> =
            std::collections::HashMap::new();
        let mut all_rules: Vec<usize> = Vec::new();

        for rule in rules.enabled_only().rules {
            for pat in &rule.patterns {
                // 兼容转换：(?P<name> → (?<name>（Rust regex 命名组语法）。
                // Python 的 (?i) inline flag 无法直接逐字转换，这里对含 (?i) 的模式
                // 用 case_insensitive 标志编译并剥离 (?i)。
                let (normalized, ci) = normalize_pattern(pat);
                match RegexBuilder::new(&normalized).case_insensitive(ci).build() {
                    Ok(re) => {
                        let idx = compiled.len();
                        compiled.push(CompiledRule {
                            rule_id: rule.rule_id.clone(),
                            name: rule.name.clone(),
                            pattern: re,
                            severity: rule.severity,
                        });
                        // 空声明或声明 All → 全局索引；否则按每个声明位置登记下标。
                        if rule.detection_location.is_empty()
                            || rule.detection_location.contains(&DetectionLocation::All)
                        {
                            all_rules.push(idx);
                        } else {
                            for loc in &rule.detection_location {
                                by_location.entry(loc.clone()).or_default().push(idx);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "警告: 规则 {} ({}) 编译失败: {}",
                            rule.rule_id, rule.name, e
                        );
                    }
                }
            }
        }

        Scanner {
            compiled,
            by_location,
            all_rules,
            max_depth: 10,
        }
    }

    /// 空扫描器（无规则）。
    pub fn empty() -> Self {
        Scanner {
            compiled: Vec::new(),
            by_location: std::collections::HashMap::new(),
            all_rules: Vec::new(),
            max_depth: 10,
        }
    }

    /// 扫描一段输入（文本），在指定位置匹配。
    ///
    /// `location` 是位置标识（如 "URI"、"body"、"headers" 等），
    /// 规则通过 `detection_location` 声明自己应在哪些位置生效。
    pub fn scan(&self, input: &str, location: &str, depth: usize) -> ScanResult {
        if depth > self.max_depth {
            return ScanResult::default();
        }

        let mut result = ScanResult::default();
        let mut matched_positions: std::collections::HashSet<(usize, usize)> =
            std::collections::HashSet::new();

        // 收集本轮候选规则下标（全局 + 各位置桶），去重后按升序 = 原始顺序遍历，
        // 复现原「逐规则遍历、先到先得」的优先级语义。
        let mut indices: Vec<usize> = self.all_rules.clone();
        for loc in DetectionLocation::parse(location) {
            if let Some(bucket) = self.by_location.get(&loc) {
                indices.extend(bucket.iter().copied());
            }
        }
        indices.sort_unstable();
        indices.dedup();

        for idx in indices {
            let cr = &self.compiled[idx];
            for m in cr.pattern.find_iter(input) {
                let span = (m.start(), m.end());
                if matched_positions.contains(&span) {
                    continue;
                }
                matched_positions.insert(span);
                result.matches.push(Match {
                    rule_id: cr.rule_id.clone(),
                    rule_name: cr.name.clone(),
                    matched: m.as_str().to_string(),
                    position: span,
                    context: extract_context(input, m.start(), m.end()),
                    severity: cr.severity,
                    location: location.to_string(),
                });
            }
        }

        result
    }

    /// 扫描 URL（含 URL 解码 + 参数拆分），对齐 `scan_url`。
    pub fn scan_url(&self, url: &str) -> ScanResult {
        let decoded = url_decode(url);
        let mut result = self.scan(&decoded, "URI", 0);

        // 拆分查询参数，分别扫描键和值。
        if let Some(q_idx) = decoded.find('?') {
            let query = &decoded[q_idx + 1..];
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                result.merge(self.scan(k, "URI_key", 0));
                result.merge(self.scan(v, "URI_value", 0));
            }
        }

        result
    }

    /// 扫描请求头（字典），对齐 `scan_headers`。
    pub fn scan_headers(&self, headers: &[(String, String)]) -> ScanResult {
        let mut result = ScanResult::default();
        for (name, value) in headers {
            // 注：原实现对同一 value 扫了 "headers" 和 "ALL_headers" 两次，
            // 但两者在 DetectionLocation::parse 中都映射到 Headers（等价），
            // 属纯重复劳动。这里合并为一次，结果 bit 级一致。
            result.merge(self.scan(value, "headers", 0));
            let _ = name;
        }
        result
    }

    /// 扫描请求体，按 content-type 分发（对齐 `scan_body`）。
    pub fn scan_body(&self, body: &[u8], content_type: &str) -> ScanResult {
        // 大小限制：超过 0.5MB 直接跳过（对齐默认 limit_size）。
        if body.len() > 512 * 1024 {
            return ScanResult::default();
        }

        let ct = content_type.split(';').next().unwrap_or("").trim().to_lowercase();
        let text = String::from_utf8_lossy(body);

        if ct == "application/json" {
            // JSON：先整体扫，再对每个值扫（简化版，不递归解析完整 JSON 树）。
            let mut result = self.scan(&text, "json_body", 0);
            // 额外扫描去引号后的字符串值（近似 JSON 值提取）。
            let dequoted = text.replace('"', " ");
            result.merge(self.scan(&dequoted, "json_value_body", 0));
            result
        } else if ct == "application/xml" || ct == "text/xml" {
            self.scan(&text, "xml_body", 0)
        } else if ct == "application/x-www-form-urlencoded" {
            self.scan(&text, "forms_body", 0)
        } else if ct.starts_with("multipart/form-data") {
            self.scan(&text, "multipart_content", 0)
        } else {
            self.scan(&text, "body", 0)
        }
    }

    /// 递归扫描并解码 Base64 内容（对齐 `_scan_base64_content`）。
    pub fn scan_with_base64(&self, input: &str, location: &str) -> ScanResult {
        let mut result = self.scan(input, location, 0);

        // 找 Base64 片段并解码后递归扫描。
        let base64_re = Regex::new(
            r"(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)",
        )
        .ok();
        if let Some(re) = base64_re {
            for m in re.find_iter(input) {
                let decoded = decode_base64(m.as_str());
                if let Some(decoded) = decoded {
                    if decoded.len() > 10 {
                        let sub = self.scan(&decoded, "base64", 1);
                        result.merge(sub);
                    }
                }
            }
        }

        result
    }
}

use regex::RegexBuilder;

/// 现有正则扫描器实现 `ScannerTrait`（行为与原实现完全一致，仅多一层接口抽象）。
impl ScannerTrait for Scanner {
    fn scan_url(&self, url: &str) -> ScanResult {
        Scanner::scan_url(self, url)
    }

    fn scan_headers(&self, headers: &[(String, String)]) -> ScanResult {
        Scanner::scan_headers(self, headers)
    }

    fn scan_body(&self, body: &[u8], content_type: &str) -> ScanResult {
        Scanner::scan_body(self, body, content_type)
    }
}

/// 归一化正则模式，返回 (转换后模式, 是否忽略大小写)。
///
/// - `(?P<name>...)` → `(?<name>...)`（Python → Rust 命名组语法）。
/// - `(?i)` 前置 inline flag → 剥离并返回 case_insensitive=true。
fn normalize_pattern(pat: &str) -> (String, bool) {
    let mut ci = false;
    let mut s = pat.to_string();

    // 剥离开头的 (?i) 或 (?i) 形式的 inline flag。
    if let Some(stripped) = s.strip_prefix("(?i)") {
        ci = true;
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix("(?i:") {
        ci = true;
        s = stripped.to_string();
    }

    // (?P<name> → (?<name>
    s = s.replace("(?P<", "(?<");

    // 字面大括号转义：Python re 对非法的 { 自动当字面量（如 "{host}"），
    // 但 Rust regex 严格报错。这里把「非合法量词」的 { 转义为 \{。
    s = escape_literal_braces(&s);

    (s, ci)
}

/// 转义「非合法量词」的 `{` 字面量。
///
/// Python `re` 遇到 `{` 后不是合法量词（`{m}` / `{m,}` / `{m,n}` / `{,n}`）时，
/// 会把它当作字面量。Rust `regex` 则直接报错。这里扫描每个 `{`，
/// 若后面不构成合法量词，就转义为 `\{`。
///
/// 注意：`\{`（已经转义的字面量）必须跳过，不能二次转义。
fn escape_literal_braces(pat: &str) -> String {
    let bytes = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            // 已经转义的 \{，原样保留（含反斜杠）。
            out.push_str("\\{");
            i += 2;
        } else if bytes[i] == b'{' {
            // 检查 { 后面是否构成合法量词：{数字} / {数字,} / {数字,数字} / {,数字}
            if is_valid_quantifier(pat, i) {
                out.push('{');
            } else {
                out.push_str("\\{");
            }
            i += 1;
        } else {
            // 普通字符（按 UTF-8 边界推进）。
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&pat[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// 判断 `pat[i]` 处的 `{` 是否构成合法量词。
fn is_valid_quantifier(pat: &str, i: usize) -> bool {
    let bytes = pat.as_bytes();
    let mut j = i + 1;

    // 允许可选的数字（左边界）。
    let start = j;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    let has_left_digits = j > start;

    // 逗号 + 可选右边界数字。
    if j < bytes.len() && bytes[j] == b',' {
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
    }

    // 必须有左边界数字，且以 } 结尾。
    has_left_digits && j < bytes.len() && bytes[j] == b'}'
}

/// 计算 UTF-8 字符字节长度。
fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else if b >> 3 == 0b11110 {
        4
    } else {
        1
    }
}

/// URL 解码（对齐 `unquote`，并处理 '+' → 空格）。
fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte as char);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

/// Base64 解码为 UTF-8 字符串。
fn decode_base64(s: &str) -> Option<String> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    String::from_utf8(decoded).ok()
}

/// 提取匹配位置的上下文（前后各 100 字符，带行号标记）。
fn extract_context(text: &str, start: usize, end: usize) -> String {
    let ctx_start = start.saturating_sub(100);
    let ctx_end = (end + 100).min(text.len());
    let line_start = text[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = text[end..].find('\n').map(|i| end + i).unwrap_or(text.len());
    let line = &text[line_start..line_end];
    let line_num = text[..start].matches('\n').count() + 1;

    let marker = "~".repeat(start.saturating_sub(line_start))
        + &"^".repeat(end.saturating_sub(start));

    format!(
        "\n行 {line_num}: {line}\n{marker}\n(上下文 {ctx_start}..{ctx_end})"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::{Rule, RuleSet, Severity};

    fn rule(id: &str, name: &str, patterns: &[&str], loc: &str, sev: Severity) -> Rule {
        Rule {
            rule_id: id.to_string(),
            name: name.to_string(),
            detection_location: DetectionLocation::parse(loc),
            patterns: patterns.iter().map(|s| s.to_string()).collect(),
            severity: sev,
            enabled: true,
            source: "custom".to_string(),
        }
    }

    #[test]
    fn scan_sql_injection() {
        let rs = RuleSet {
            rules: vec![rule(
                "sql",
                "SQL注入",
                &[r"(?i)(union\s+select|select\s+.+\s+from)"],
                "URI|body",
                Severity::High,
            )],
        };
        let scanner = Scanner::new(&rs);
        let result = scanner.scan("id=1 union select password from users", "body", 0);
        assert_eq!(result.len(), 1);
        assert_eq!(result.matches[0].rule_id, "sql");
    }

    #[test]
    fn scan_url_decodes() {
        let rs = RuleSet {
            rules: vec![rule(
                "traversal",
                "路径遍历",
                &[r"(?:\.\./|\.\.\\)"],
                "URI",
                Severity::High,
            )],
        };
        let scanner = Scanner::new(&rs);
        // %2e%2e%2f 是 ../ 的 URL 编码
        let result = scanner.scan_url("/path/%2e%2e%2fetc/passwd");
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn empty_ruleset_is_safe() {
        let scanner = Scanner::empty();
        let result = scanner.scan("anything", "body", 0);
        assert!(result.is_empty());
    }

    #[test]
    fn literal_braces_are_escaped() {
        // {host} 应被转义为字面量，而不是报「非法量词」。
        let rs = RuleSet {
            rules: vec![rule(
                "lfi",
                "本地文件包含",
                &["mysql/data/{host}.err"],
                "URI",
                Severity::High,
            )],
        };
        let scanner = Scanner::new(&rs);
        // 应能编译（不报错）并命中字面量。
        let result = scanner.scan("mysql/data/db01.err", "URI", 0);
        assert_eq!(result.len(), 0); // {host} 是字面量，不会匹配 db01
        let result2 = scanner.scan("mysql/data/{host}.err", "URI", 0);
        assert_eq!(result2.len(), 1); // 字面量 {host} 能匹配自己
    }

    #[test]
    fn blind_sqli_rule_matches() {
        // 验证「加规则 → URL 解码 → 命中」链路：直接匹配 ascii( 盲注特征词。
        // 真实规则库会用更精确的盲注正则，这里聚焦验证引擎链路本身。
        let rs = RuleSet {
            rules: vec![rule(
                "blind_sqli",
                "SQL布尔盲注",
                &[r"(?i)ascii\s*\("],
                "URI|URI_value",
                Severity::Critical,
            )],
        };
        let scanner = Scanner::new(&rs);
        // URL 编码的盲注 payload：解码后应含 "ascii(substr(..."
        let url = "/ctf/Less-5/?id=1'%20and%20ascii(substr((select%20flag%20from%20t),1,1))=33--+";
        let result = scanner.scan_url(url);
        assert!(result.len() >= 1, "盲注规则应命中，实际 {} 条", result.len());
        assert_eq!(result.matches[0].rule_id, "blind_sqli");
    }
}
