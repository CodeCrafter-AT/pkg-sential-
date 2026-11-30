use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    config::{RiskLevel, RiskThresholds},
    scanner::{Finding, FindingCategory, Severity},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: FindingCategory,
    pub finding_count: usize,
    pub max_severity: Option<Severity>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
    pub has_confirmed_malicious: bool,
    pub findings: Vec<Finding>,
    pub category_summaries: Vec<CategorySummary>,
}

/// Evaluates deduplicated risk score (0-100), correlation boosts, and category summaries.
pub fn assess_risk(mut findings: Vec<Finding>, thresholds: &RiskThresholds) -> RiskAssessment {
    let mut seen_rule_file = HashSet::new();
    let mut rule_occurrences: BTreeMap<String, usize> = BTreeMap::new();
    let mut score_sum: u32 = 0;

    let mut has_lifecycle = false;
    let mut has_network = false;
    let mut has_secrets = false;
    let mut has_obfuscation = false;
    let mut has_confirmed = false;

    for f in &findings {
        if f.confirmed_malicious {
            has_confirmed = true;
        }
        match f.category {
            FindingCategory::Lifecycle if f.severity >= Severity::Medium => has_lifecycle = true,
            FindingCategory::Network if f.severity >= Severity::Medium => has_network = true,
            FindingCategory::Secrets if f.severity >= Severity::High => has_secrets = true,
            FindingCategory::Obfuscation if f.severity >= Severity::Medium => {
                has_obfuscation = true
            }
            _ => {}
        }

        // Prevent double counting identical (rule_id, file_path) pairs and cap repeated rule noise.
        let key = format!("{}:{}", f.rule_id, f.file_path);
        if seen_rule_file.insert(key) {
            let count = rule_occurrences.entry(f.rule_id.clone()).or_insert(0);
            *count += 1;
            if *count == 1 {
                score_sum = score_sum.saturating_add(u32::from(f.base_points));
            } else if *count <= 3 {
                // Diminishing contribution when same rule triggers across multiple distinct files.
                score_sum = score_sum.saturating_add(u32::from(f.base_points) / 3);
            }
        }
    }

    // Correlation rules: escalate when independent threat capabilities combine.
    if has_secrets && has_network {
        score_sum = score_sum.saturating_add(25);
        findings.push(Finding {
            id: format!("F-{:04}", findings.len() + 1),
            rule_id: "CORR-CREDENTIAL-EXFILTRATION".into(),
            severity: Severity::Critical,
            category: FindingCategory::Secrets,
            confirmed_malicious: false,
            file_path: "correlation".into(),
            line: None,
            snippet: None,
            explanation: "High-confidence threat correlation: package combines sensitive credential/environment access with outbound network primitives.".into(),
            evidence: "categories=[Secrets, Network]".into(),
            recommended_action: "Reject installation unless credential transmission is explicitly documented.".into(),
            base_points: 25,
        });
    }

    if has_lifecycle && (has_network || has_obfuscation) {
        score_sum = score_sum.saturating_add(15);
        findings.push(Finding {
            id: format!("F-{:04}", findings.len() + 1),
            rule_id: "CORR-HOOK-WITH-PAYLOAD".into(),
            severity: Severity::Critical,
            category: FindingCategory::Lifecycle,
            confirmed_malicious: false,
            file_path: "correlation".into(),
            line: None,
            snippet: None,
            explanation: "High-confidence threat correlation: install lifecycle hooks co-occur with network or obfuscation primitives.".into(),
            evidence: format!(
                "lifecycle=true, network={has_network}, obfuscation={has_obfuscation}"
            ),
            recommended_action: "Never run lifecycle scripts automatically for this package.".into(),
            base_points: 15,
        });
    }

    let final_score = score_sum.min(100) as u8;
    let level = thresholds.classify(final_score);

    let ordered_categories = [
        FindingCategory::Lifecycle,
        FindingCategory::Network,
        FindingCategory::Secrets,
        FindingCategory::Obfuscation,
        FindingCategory::Typosquatting,
        FindingCategory::Dependencies,
    ];

    let category_summaries = ordered_categories
        .iter()
        .map(|cat| summarize_category(*cat, &findings))
        .collect();

    RiskAssessment {
        score: final_score,
        level,
        has_confirmed_malicious: has_confirmed,
        findings,
        category_summaries,
    }
}

fn summarize_category(category: FindingCategory, findings: &[Finding]) -> CategorySummary {
    let matching: Vec<&Finding> = findings.iter().filter(|f| f.category == category).collect();
    let max_severity = matching.iter().map(|f| f.severity).max();

    let summary = if matching.is_empty() {
        match category {
            FindingCategory::Lifecycle => "No suspicious hooks detected.".into(),
            FindingCategory::Network => "No suspicious patterns detected.".into(),
            FindingCategory::Secrets => "No suspicious patterns detected.".into(),
            FindingCategory::Obfuscation => "No suspicious payloads detected.".into(),
            FindingCategory::Typosquatting => "No significant similarity detected.".into(),
            FindingCategory::Dependencies => {
                "Analysis completed (no dependency risks flagged).".into()
            }
            FindingCategory::Integrity => "SHA-256 verified.".into(),
        }
    } else {
        format!(
            "{} finding(s) (highest severity: {})",
            matching.len(),
            max_severity.map_or_else(|| "INFO".into(), |s| s.to_string())
        )
    };

    CategorySummary {
        category,
        finding_count: matching.len(),
        max_severity,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplication_prevents_repeated_rule_inflation_and_correlates_exfil() {
        let f_sec = Finding {
            id: "F-1".into(),
            rule_id: "SEC-SSH-KEY-ACCESS".into(),
            severity: Severity::Critical,
            category: FindingCategory::Secrets,
            confirmed_malicious: false,
            file_path: "index.js".into(),
            line: Some(1),
            snippet: None,
            explanation: "ssh".into(),
            evidence: "id_rsa".into(),
            recommended_action: "reject".into(),
            base_points: 40,
        };
        let f_net = Finding {
            id: "F-2".into(),
            rule_id: "NET-HTTP-OR-WS".into(),
            severity: Severity::Medium,
            category: FindingCategory::Network,
            confirmed_malicious: false,
            file_path: "index.js".into(),
            line: Some(2),
            snippet: None,
            explanation: "http".into(),
            evidence: "fetch".into(),
            recommended_action: "review".into(),
            base_points: 12,
        };
        let assessment = assess_risk(
            vec![f_sec.clone(), f_sec, f_net],
            &RiskThresholds::default(),
        );
        // 40 (deduped) + 12 + 25 correlation = 77 (HIGH)
        assert_eq!(assessment.score, 77);
        assert_eq!(assessment.level, RiskLevel::High);
        assert!(assessment
            .findings
            .iter()
            .any(|f| f.rule_id == "CORR-CREDENTIAL-EXFILTRATION"));
    }
}
