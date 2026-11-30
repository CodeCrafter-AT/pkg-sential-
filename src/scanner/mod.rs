pub mod dependencies;
pub mod lifecycle;
pub mod network;
pub mod obfuscation;
pub mod secrets;
pub mod typosquatting;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    archive::InspectedArchive,
    config::Ecosystem,
    ecosystems::{PackageMetadata, TransitiveNode},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Lifecycle,
    Network,
    Secrets,
    Obfuscation,
    Typosquatting,
    Dependencies,
    Integrity,
}

impl std::fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Lifecycle => "Lifecycle Scripts",
            Self::Network => "Network Operations",
            Self::Secrets => "Sensitive Data Access",
            Self::Obfuscation => "Obfuscation",
            Self::Typosquatting => "Typosquatting",
            Self::Dependencies => "Dependencies",
            Self::Integrity => "Artifact Integrity",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub category: FindingCategory,
    /// True only for confirmed malicious threat-intelligence matches; false for behavioral heuristics.
    pub confirmed_malicious: bool,
    pub file_path: String,
    pub line: Option<usize>,
    pub snippet: Option<String>,
    pub explanation: String,
    pub evidence: String,
    pub recommended_action: String,
    pub base_points: u8,
}

pub struct ScanContext<'a> {
    pub ecosystem: Ecosystem,
    pub metadata: &'a PackageMetadata,
    pub archive: &'a InspectedArchive,
    pub transitive: &'a [TransitiveNode],
}

pub fn run_all_analyzers(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(lifecycle::analyze(ctx));
    findings.extend(network::analyze(ctx));
    findings.extend(secrets::analyze(ctx));
    findings.extend(obfuscation::analyze(ctx));
    findings.extend(typosquatting::analyze(ctx));
    findings.extend(dependencies::analyze(ctx));

    for (idx, f) in findings.iter_mut().enumerate() {
        f.id = format!("F-{:04}", idx + 1);
    }
    findings
}

pub(crate) fn is_code_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".zsh")
        || lower.ends_with(".py")
        || lower.ends_with(".ps1")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
}

pub(crate) fn first_line_matches(
    content: &str,
    re: &Regex,
    max_hits: usize,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || (trimmed.starts_with('#') && !trimmed.starts_with("#!"))
        {
            continue;
        }
        if re.is_match(raw_line) {
            let snippet = if trimmed.len() > 140 {
                format!("{}...", &trimmed[..140])
            } else {
                trimmed.to_string()
            };
            out.push((idx + 1, snippet));
            if out.len() >= max_hits {
                break;
            }
        }
    }
    out
}
