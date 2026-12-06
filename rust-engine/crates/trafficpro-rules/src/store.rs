//! 规则加载层：从 YAML / `.rule` 文件 / SQLite 加载规则。
//!
//! 对齐 Python `RuleStore` 的加载顺序与语义：
//! 1. `config_baseline.yaml` 的 `safety_testing` 段 → 基线规则。
//! 2. 基线规则里引用 `.rule` 文件 → 逐行展开为正则。
//! 3. SQLite `rules` 表 → 自定义规则 + enabled/deleted 状态覆盖。
//!
//! 关键：**所有源都可空**。缺 YAML / 缺 DB / 缺 `.rule` 文件都不会报错，
//! 只是少加载一些规则。这样引擎在「空规则库」下也能正常启动。

use std::path::Path;

use serde::Deserialize;

use super::rule::{DetectionLocation, Rule, RuleSet, Severity};

/// 规则加载器。
pub struct RuleStore {
    /// 基线 YAML 路径（可空）。
    baseline_path: Option<String>,
    /// `.rule` 文件所在目录（`lib/`，可空）。
    lib_dir: Option<String>,
    /// SQLite 数据库路径（可空）。
    db_path: Option<String>,
}

impl Default for RuleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleStore {
    pub fn new() -> Self {
        RuleStore {
            baseline_path: None,
            lib_dir: None,
            db_path: None,
        }
    }

    /// 设置基线 YAML 路径。
    pub fn with_baseline(mut self, path: impl Into<String>) -> Self {
        self.baseline_path = Some(path.into());
        self
    }

    /// 设置 `.rule` 文件目录。
    pub fn with_lib_dir(mut self, dir: impl Into<String>) -> Self {
        self.lib_dir = Some(dir.into());
        self
    }

    /// 设置 SQLite 数据库路径。
    pub fn with_db(mut self, path: impl Into<String>) -> Self {
        self.db_path = Some(path.into());
        self
    }

    /// 加载合并后的规则集（基线 + 自定义，只保留启用）。
    pub fn load(&self) -> RuleSet {
        let mut rules = Vec::new();

        // 1. 基线 YAML。
        if let Some(path) = &self.baseline_path {
            rules.extend(self.load_baseline(path));
        }

        // 2. SQLite 自定义规则（覆盖 enabled/deleted 状态）。
        if let Some(path) = &self.db_path {
            rules.extend(self.load_db(path));
        }

        // 去重：SQLite 中的 rule_id 覆盖基线同 id（对齐 Python 语义，自定义优先）。
        let mut merged = RuleSet::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        // 先放基线，再放自定义（自定义后插入但用 seen 去重时保留最后一个）。
        // 这里改为：遍历时，后出现的（SQLite）覆盖先出现的（基线）。
        for r in rules.iter().rev() {
            if seen.insert(r.rule_id.clone()) {
                merged.rules.push(r.clone());
            }
        }
        merged.rules.reverse();

        merged
    }

    /// 加载基线 YAML 的 `safety_testing` 段。
    fn load_baseline(&self, path: &str) -> Vec<Rule> {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("警告: 基线规则文件 {path} 读取失败: {e}");
                return Vec::new();
            }
        };

        let parsed: BaselineYaml = match serde_yaml::from_str(&content) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("警告: 基线规则文件 {path} 解析失败: {e}");
                return Vec::new();
            }
        };

        let mut rules = Vec::new();
        for (rule_id, data) in parsed.safety_testing.unwrap_or_default() {
            let names = as_list(data.name.clone());
            let locations = as_list(data.detection_location.clone());
            let severities = as_list(data.severity.clone());
            let patterns = self.expand_rule_files(as_list(data.rules.clone()));

            if patterns.is_empty() {
                continue;
            }

            let sev = severities
                .first()
                .map(|s| Severity::from_str_alias(s))
                .unwrap_or(Severity::Medium);

            // 规则名取第一个（对齐 Python：names 与 rules 数量一致时一一对应，否则用第一个）。
            let name = names.first().cloned().unwrap_or_else(|| rule_id.clone());

            let locs: Vec<DetectionLocation> = locations
                .iter()
                .flat_map(|l| DetectionLocation::parse(l))
                .collect();

            rules.push(Rule {
                rule_id: rule_id.clone(),
                name,
                detection_location: locs,
                patterns,
                severity: sev,
                enabled: true,
                source: "baseline".to_string(),
            });
        }

        rules
    }

    /// 展开 `.rule` 文件引用为逐行正则。
    fn expand_rule_files(&self, patterns: Vec<String>) -> Vec<String> {
        let mut out = Vec::new();
        for p in patterns {
            if p.ends_with(".rule") {
                let full = match &self.lib_dir {
                    Some(dir) => Path::new(dir).join(&p),
                    None => Path::new(&p).to_path_buf(),
                };
                match std::fs::read_to_string(&full) {
                    Ok(content) => {
                        for line in content.lines() {
                            let line = line.trim();
                            if !line.is_empty() && !line.starts_with('#') {
                                out.push(line.to_string());
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("警告: 规则文件 {} 未找到或读取失败: {e}", full.display());
                    }
                }
            } else {
                out.push(p);
            }
        }
        out
    }

    /// 从 SQLite `rules` 表加载自定义规则（对齐 Python `get_merged_rules`）。
    fn load_db(&self, path: &str) -> Vec<Rule> {
        let conn = match rusqlite::Connection::open(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("警告: 规则数据库 {path} 打开失败: {e}");
                return Vec::new();
            }
        };

        let mut stmt = match conn.prepare(
            "SELECT rule_id, name, detection_location, rules, severity, enabled, source \
             FROM rules WHERE deleted=0 AND enabled=1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(), // 表可能不存在，静默跳过。
        };

        let mut rules = Vec::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
            ))
        });

        let rows = match rows {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        for row in rows.flatten() {
            let (rule_id, name, loc, patterns, severity, enabled, source) = row;

            let names = parse_json_list(&name);
            let locs = parse_json_list(&loc);
            let pats = self.expand_rule_files(parse_json_list(&patterns));
            let sevs = parse_json_list(&severity);

            if pats.is_empty() {
                continue;
            }

            let sev = sevs
                .first()
                .map(|s| Severity::from_str_alias(s))
                .unwrap_or(Severity::Medium);
            let name = names.first().cloned().unwrap_or_else(|| rule_id.clone());
            let locs: Vec<DetectionLocation> = locs.iter().flat_map(|l| DetectionLocation::parse(l)).collect();

            rules.push(Rule {
                rule_id: rule_id.clone(),
                name,
                detection_location: locs,
                patterns: pats,
                severity: sev,
                enabled: enabled != 0,
                source,
            });
        }

        rules
    }
}

/// 基线 YAML 结构（只关心 `safety_testing` 段）。
#[derive(Debug, Deserialize)]
struct BaselineYaml {
    safety_testing: Option<std::collections::BTreeMap<String, BaselineRuleData>>,
}

#[derive(Debug, Deserialize, Default, Clone)]
struct BaselineRuleData {
    name: Option<serde_yaml::Value>,
    detection_location: Option<serde_yaml::Value>,
    rules: Option<serde_yaml::Value>,
    severity: Option<serde_yaml::Value>,
}

/// 将 YAML/JSON 值归一化为字符串列表。
fn as_list(v: Option<serde_yaml::Value>) -> Vec<String> {
    match v {
        None => Vec::new(),
        Some(serde_yaml::Value::String(s)) => vec![s],
        Some(serde_yaml::Value::Sequence(seq)) => seq
            .into_iter()
            .filter_map(|v| match v {
                serde_yaml::Value::String(s) => Some(s),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(serde_yaml::Value::Number(n)) => vec![n.to_string()],
        Some(other) => vec![serde_json::to_string(&other).unwrap_or_default()],
    }
}

/// 解析 JSON 字符串数组（SQLite 里存的是 JSON 序列化的列表）。
fn parse_json_list(s: &str) -> Vec<String> {
    match serde_json::from_str::<Vec<String>>(s) {
        Ok(v) => v,
        Err(_) => match serde_json::from_str::<String>(s) {
            Ok(single) => vec![single],
            Err(_) => Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_store_loads_empty() {
        let store = RuleStore::new();
        let rs = store.load();
        assert!(rs.is_empty());
    }

    #[test]
    fn load_rule_file_expands_lines() {
        // 用临时目录测试 .rule 文件展开。
        let dir = std::env::temp_dir().join("trafficpro_rules_test");
        std::fs::create_dir_all(&dir).unwrap();
        let rule_file = dir.join("test.rule");
        std::fs::write(&rule_file, "# 注释\npattern1\n\npattern2\n").unwrap();

        let store = RuleStore::new().with_lib_dir(dir.to_str().unwrap().to_string());
        let expanded = store.expand_rule_files(vec!["test.rule".to_string()]);
        assert_eq!(expanded, vec!["pattern1", "pattern2"]);

        std::fs::remove_dir_all(&dir).ok();
    }
}
