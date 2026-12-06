//! 规则数据结构：对齐 Python `rules` 表 + `config_baseline.yaml` 契约。

use serde::{Deserialize, Serialize};

/// 威胁严重性（对齐 Python `SeverityLevel`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// 从中文/英文别名归一化（对齐 Python `normalize_severity`）。
    pub fn from_str_alias(s: &str) -> Severity {
        let t = s.trim();
        let lower = t.to_lowercase();
        match lower.as_str() {
            "critical" | "严重" => Severity::Critical,
            "high" | "高" | "高危" => Severity::High,
            "medium" | "中" | "中危" | "med" => Severity::Medium,
            "low" | "低" | "低危" => Severity::Low,
            "info" | "information" | "信息" => Severity::Info,
            _ => {
                // 模糊包含（对齐 Python 的兜底逻辑）。
                if lower.contains("严重") || lower.contains("critical") {
                    Severity::Critical
                } else if lower.contains("高危") || lower.contains("high") {
                    Severity::High
                } else if lower.contains("低危") || lower.contains("low") {
                    Severity::Low
                } else if lower.contains("信息") || lower.contains("info") {
                    Severity::Info
                } else {
                    Severity::Medium
                }
            }
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

/// 检测位置：规则声明在 HTTP 请求的哪个部分匹配。
///
/// 对齐 Python `detection_location` 字段的取值空间。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionLocation {
    /// 全部位置（默认）。
    All,
    /// URI 路径与查询。
    Uri,
    /// URI 参数键。
    UriKey,
    /// URI 参数值。
    UriValue,
    /// 请求头。
    Headers,
    /// 请求体（原始）。
    Body,
    /// JSON 请求体。
    JsonBody,
    /// XML 请求体。
    XmlBody,
    /// 表单（x-www-form-urlencoded）。
    FormsBody,
    /// multipart 文件名。
    MultipartFileName,
    /// multipart 内容。
    MultipartContent,
    /// Base64 解码后的内容。
    Base64,
    /// 其他/未知位置（原样保留字符串）。
    Other(String),
}

impl DetectionLocation {
    /// 从字符串解析（对齐 Python `_should_scan_location` 的 location 语义）。
    pub fn parse(s: &str) -> Vec<DetectionLocation> {
        s.split('|')
            .map(|part| part.trim())
            .filter(|p| !p.is_empty())
            .map(|p| match p.to_ascii_lowercase().as_str() {
                "all" => DetectionLocation::All,
                "uri" => DetectionLocation::Uri,
                "uri_key" => DetectionLocation::UriKey,
                "uri_value" => DetectionLocation::UriValue,
                "headers" | "all_headers" => DetectionLocation::Headers,
                "body" | "r_body" => DetectionLocation::Body,
                "json_body" | "json_key_body" | "json_value_body" | "json_item_body" => {
                    DetectionLocation::JsonBody
                }
                "xml_body" | "xml_attribute_body" | "xml_value_body" => DetectionLocation::XmlBody,
                "forms_body" | "forms_key_body" | "forms_value_body" => DetectionLocation::FormsBody,
                "multipart_file_name_body" | "multipart:filename" => {
                    DetectionLocation::MultipartFileName
                }
                "multipart_content" | "multipart:content" | "multipart_data_body" => {
                    DetectionLocation::MultipartContent
                }
                "base64" => DetectionLocation::Base64,
                other => DetectionLocation::Other(other.to_string()),
            })
            .collect()
    }

    /// 判断当前位置是否命中规则声明的位置集合（对齐 `_should_scan_location`）。
    pub fn matches(&self, declared: &[DetectionLocation], current: &str) -> bool {
        if declared.is_empty() {
            return true;
        }
        // 排除项（以 ! 开头）在 parse 阶段已无法表达，这里只处理包含/ALL。
        // 完整语义见 Scanner 的 should_scan_location。
        let _ = current;
        declared.contains(&DetectionLocation::All) || declared.contains(self)
    }
}

/// 单条规则：一组正则 + 检测位置 + 严重性。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// 规则 ID（对齐 Python `rule_id`）。
    pub rule_id: String,
    /// 规则名（用于告警展示）。
    pub name: String,
    /// 检测位置（对齐 `detection_location`）。
    pub detection_location: Vec<DetectionLocation>,
    /// 正则模式列表（对齐 `rules`）。
    pub patterns: Vec<String>,
    /// 严重性（对齐 `severity`）。
    pub severity: Severity,
    /// 是否启用。
    pub enabled: bool,
    /// 来源：baseline / custom。
    pub source: String,
}

/// 规则集：一组规则的集合（对齐 `get_merged_rules` 的 `safety_testing` map）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// 只保留启用的规则。
    pub fn enabled_only(&self) -> RuleSet {
        RuleSet {
            rules: self.rules.iter().filter(|r| r.enabled).cloned().collect(),
        }
    }

    /// 规则总数。
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}
