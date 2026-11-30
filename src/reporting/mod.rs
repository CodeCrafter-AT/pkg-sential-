use std::{fs, path::Path};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    archive::InspectedArchive,
    config::{Ecosystem, RiskLevel},
    ecosystems::{PackageMetadata, TransitiveNode},
    errors::{Result, SentinelError},
    risk::RiskAssessment,
    scanner::Finding,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub scan_id: String,
    pub timestamp: DateTime<Utc>,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub requested_version: String,
    pub resolved_version: String,
    pub artifact_sha256: String,
    pub archive_size_bytes: u64,
    pub entry_count: usize,
    pub risk_score: u8,
    pub classification: RiskLevel,
    pub has_confirmed_malicious: bool,
    pub transitive_count: usize,
    pub category_summaries: Vec<crate::risk::CategorySummary>,
    pub findings: Vec<Finding>,
    pub transitive_nodes: Vec<TransitiveNode>,
}

impl SecurityReport {
    pub fn build(
        requested_version: Option<&str>,
        metadata: &PackageMetadata,
        archive: &InspectedArchive,
        transitive: &[TransitiveNode],
        assessment: RiskAssessment,
    ) -> Self {
        Self {
            scan_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            ecosystem: metadata.ecosystem,
            package_name: metadata.name.clone(),
            requested_version: requested_version.unwrap_or("latest").to_string(),
            resolved_version: metadata.version.clone(),
            artifact_sha256: archive.sha256.clone(),
            archive_size_bytes: archive.archive_size,
            entry_count: archive.entry_count,
            risk_score: assessment.score,
            classification: assessment.level,
            has_confirmed_malicious: assessment.has_confirmed_malicious,
            transitive_count: transitive.len(),
            category_summaries: assessment.category_summaries,
            findings: assessment.findings,
            transitive_nodes: transitive.to_vec(),
        }
    }

    pub fn save_to_dir(&self, reports_dir: &Path) -> Result<std::path::PathBuf> {
        fs::create_dir_all(reports_dir)?;
        let path = reports_dir.join(format!("{}.json", self.scan_id));
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| SentinelError::Config(format!("failed serializing report: {e}")))?;
        fs::write(&path, json)?;
        Ok(path)
    }

    pub fn load_from_dir(reports_dir: &Path, scan_id: &str) -> Result<Self> {
        if scan_id.contains("..") || scan_id.contains('/') || scan_id.contains('\\') {
            return Err(SentinelError::ReportNotFound(scan_id.to_string()));
        }
        let path = reports_dir.join(format!("{scan_id}.json"));
        if !path.exists() {
            return Err(SentinelError::ReportNotFound(scan_id.to_string()));
        }
        let raw = fs::read_to_string(&path)?;
        serde_json::from_str(&raw)
            .map_err(|e| SentinelError::Config(format!("invalid report JSON: {e}")))
    }

    pub fn export_json(&self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| SentinelError::Config(format!("failed serializing report: {e}")))?;
        fs::write(dest, json)?;
        Ok(())
    }
}

pub fn print_terminal_summary(report: &SecurityReport) {
    println!();
    println!("PKG-SENTINEL SECURITY REPORT");
    println!();
    println!("Scan ID:           {}", report.scan_id);
    println!("Package:           {}", report.package_name);
    println!("Requested Version: {}", report.requested_version);
    println!("Resolved Version:  {}", report.resolved_version);
    println!("Ecosystem:         {}", report.ecosystem);
    println!("Artifact SHA-256:  {}", report.artifact_sha256);
    println!(
        "Archive Stats:     {} bytes ({} entries, {} transitive deps inspected)",
        report.archive_size_bytes, report.entry_count, report.transitive_count
    );
    println!();
    println!("Security Analysis:");
    for cat in &report.category_summaries {
        println!("- {}: {}", cat.category, cat.summary);
    }
    println!();
    println!("Risk Score:        {:02}/100", report.risk_score);
    println!("Classification:    {}", report.classification);
    if report.has_confirmed_malicious {
        println!("Intel Alert:       CONFIRMED MALICIOUS INDICATOR DETECTED");
    }
    println!();
}

pub fn print_detailed_findings(report: &SecurityReport) {
    println!();
    println!(
        "Detailed Findings ({} total) for {}@{}:",
        report.findings.len(),
        report.package_name,
        report.resolved_version
    );
    if report.findings.is_empty() {
        println!("  No findings reported.");
        println!();
        return;
    }
    for f in &report.findings {
        let loc = match f.line {
            Some(l) => format!("{}:{}", f.file_path, l),
            None => f.file_path.clone(),
        };
        let tag = if f.confirmed_malicious {
            "CONFIRMED-INTEL"
        } else {
            "HEURISTIC"
        };
        println!(
            "  [{} | {} | {} | {}] {}",
            f.id, f.severity, f.rule_id, tag, loc
        );
        println!("    Explanation: {}", f.explanation);
        if let Some(snip) = &f.snippet {
            println!("    Snippet:     {snip}");
        }
        println!("    Action:      {}", f.recommended_action);
    }
    println!();
}
