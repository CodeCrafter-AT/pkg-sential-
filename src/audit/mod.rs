use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    config::{Ecosystem, RiskLevel},
    errors::{Result, SentinelError},
};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    ScanOnly,
    Approved,
    Rejected,
    DeniedByPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOutcome {
    NotAttempted,
    DryRun,
    Installed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPayload {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub scan_id: String,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub resolved_version: String,
    pub artifact_sha256: String,
    pub risk_score: u8,
    pub classification: RiskLevel,
    pub decision: AuditDecision,
    pub install_outcome: InstallOutcome,
    pub notes: Option<String>,
    pub prev_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(flatten)]
    pub payload: AuditPayload,
    pub entry_hash: String,
}

impl AuditPayload {
    pub fn compute_hash(&self) -> Result<String> {
        let canonical = serde_json::to_string(self)
            .map_err(|e| SentinelError::AuditIntegrity(format!("serialize error: {e}")))?;
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        Ok(format!("{:x}", hasher.finalize()))
    }
}

#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub scan_id: String,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub resolved_version: String,
    pub artifact_sha256: String,
    pub risk_score: u8,
    pub classification: RiskLevel,
    pub decision: AuditDecision,
    pub install_outcome: InstallOutcome,
    pub notes: Option<String>,
}

pub fn append_audit_record(log_path: &Path, entry: NewAuditEntry) -> Result<AuditRecord> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let existing = read_audit_history(log_path)?;
    let (next_seq, prev_hash) = match existing.last() {
        Some(last) => (last.payload.seq + 1, last.entry_hash.clone()),
        None => (1, GENESIS_HASH.to_string()),
    };

    let payload = AuditPayload {
        seq: next_seq,
        timestamp: Utc::now(),
        scan_id: entry.scan_id,
        ecosystem: entry.ecosystem,
        package_name: entry.package_name,
        resolved_version: entry.resolved_version,
        artifact_sha256: entry.artifact_sha256,
        risk_score: entry.risk_score,
        classification: entry.classification,
        decision: entry.decision,
        install_outcome: entry.install_outcome,
        notes: entry.notes,
        prev_hash,
    };
    let entry_hash = payload.compute_hash()?;
    let record = AuditRecord {
        payload,
        entry_hash,
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let line = serde_json::to_string(&record)
        .map_err(|e| SentinelError::AuditIntegrity(format!("serialize error: {e}")))?;
    writeln!(file, "{line}")?;
    file.sync_all()?;

    Ok(record)
}

pub fn read_audit_history(log_path: &Path) -> Result<Vec<AuditRecord>> {
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(log_path)?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord = serde_json::from_str(&line).map_err(|e| {
            SentinelError::AuditIntegrity(format!("corrupt audit JSON at line {}: {e}", idx + 1))
        })?;
        records.push(rec);
    }
    Ok(records)
}

/// Verifies the entire SHA-256 hash chain of `audit.jsonl`, returning total verified records.
pub fn verify_audit_chain(log_path: &Path) -> Result<usize> {
    let records = read_audit_history(log_path)?;
    let mut expected_prev = GENESIS_HASH.to_string();

    for (expected_seq, rec) in (1u64..).zip(records.iter()) {
        if rec.payload.seq != expected_seq {
            return Err(SentinelError::AuditIntegrity(format!(
                "sequence gap at seq {}: expected {}",
                rec.payload.seq, expected_seq
            )));
        }
        if rec.payload.prev_hash != expected_prev {
            return Err(SentinelError::AuditIntegrity(format!(
                "hash chain broken at seq {}: prev_hash mismatch",
                rec.payload.seq
            )));
        }
        let recomputed = rec.payload.compute_hash()?;
        if recomputed != rec.entry_hash {
            return Err(SentinelError::AuditIntegrity(format!(
                "tampered audit record detected at seq {}: entry_hash mismatch",
                rec.payload.seq
            )));
        }
        expected_prev = rec.entry_hash.clone();
    }

    Ok(records.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("audit.jsonl");

        append_audit_record(
            &log_path,
            NewAuditEntry {
                scan_id: "scan-1".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "lodash".into(),
                resolved_version: "4.17.21".into(),
                artifact_sha256: "abc".into(),
                risk_score: 0,
                classification: RiskLevel::Low,
                decision: AuditDecision::Approved,
                install_outcome: InstallOutcome::Installed,
                notes: None,
            },
        )
        .unwrap();

        append_audit_record(
            &log_path,
            NewAuditEntry {
                scan_id: "scan-2".into(),
                ecosystem: Ecosystem::Npm,
                package_name: "evil".into(),
                resolved_version: "1.0.0".into(),
                artifact_sha256: "def".into(),
                risk_score: 85,
                classification: RiskLevel::Critical,
                decision: AuditDecision::Rejected,
                install_outcome: InstallOutcome::NotAttempted,
                notes: None,
            },
        )
        .unwrap();

        assert_eq!(verify_audit_chain(&log_path).unwrap(), 2);

        // Tamper with line 1 risk_score
        let raw = fs::read_to_string(&log_path).unwrap();
        let tampered = raw.replacen("\"risk_score\":0", "\"risk_score\":99", 1);
        fs::write(&log_path, tampered).unwrap();
        assert!(matches!(
            verify_audit_chain(&log_path).unwrap_err(),
            SentinelError::AuditIntegrity(_)
        ));
    }
}
