//! TrafficPro-R 规则引擎：规则数据结构 + 加载 + 扫描。
//!
//! 架构原则：**规则是数据，扫描器是纯逻辑**。
//! - [`Rule`] / [`RuleSet`] 描述一条/一组规则（对齐 Python `rules` 表契约）。
//! - [`RuleStore`] 负责从 YAML / `.rule` 文件 / SQLite 加载规则（源可空，空库也能跑）。
//! - [`Scanner`] 只依赖传入的规则列表做扫描，不关心规则从哪来。
//!
//! 这样「加规则」= 往数据源里塞数据，扫描器零改动。

pub mod rule;
pub mod scanner;
pub mod store;

pub use rule::{Rule, RuleSet, Severity};
pub use scanner::{Match, ScanResult, Scanner, ScannerTrait};
pub use store::RuleStore;
