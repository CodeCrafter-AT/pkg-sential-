use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
};

use crate::{
    config::{PolicyConfig, RiskLevel},
    errors::{Result, SentinelError},
    reporting::{print_detailed_findings, SecurityReport},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved,
    Rejected,
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub yes: bool,
    pub dry_run: bool,
    pub allow_risk: Option<RiskLevel>,
    pub deny_risk: Option<RiskLevel>,
    pub export_path: Option<PathBuf>,
}

/// Evaluates policy gates and either obtains explicit interactive approval or enforces non-interactive rules.
pub fn request_approval(
    report: &SecurityReport,
    policy: &PolicyConfig,
    req: &ApprovalRequest,
) -> Result<ApprovalOutcome> {
    let deny_threshold = req.deny_risk.unwrap_or(policy.deny_at_or_above);

    if policy.block_confirmed_malicious && report.has_confirmed_malicious {
        return Err(SentinelError::PolicyDenied(
            "confirmed malicious threat intelligence indicator present".into(),
        ));
    }

    if policy.strict && report.classification >= RiskLevel::High {
        return Err(SentinelError::PolicyDenied(format!(
            "strict policy forbids installing {} risk packages (score {}/100)",
            report.classification, report.risk_score
        )));
    }

    if report.classification >= deny_threshold
        && req.allow_risk.map_or(true, |a| report.classification > a)
    {
        return Err(SentinelError::PolicyDenied(format!(
            "package risk {} ({}/100) meets or exceeds deny policy threshold {}",
            report.classification, report.risk_score, deny_threshold
        )));
    }

    if req.dry_run {
        return Ok(ApprovalOutcome::Rejected);
    }

    let is_tty = io::stdin().is_terminal();
    if req.yes || !is_tty {
        if !req.yes {
            return Err(SentinelError::ApprovalRequired);
        }
        let max_auto = req.allow_risk.unwrap_or(policy.non_interactive_max_risk);
        if report.classification > max_auto {
            return Err(SentinelError::PolicyDenied(format!(
                "non-interactive --yes cannot approve {} risk ({}/100); max allowed is {} (override explicitly with --allow-risk)",
                report.classification, report.risk_score, max_auto
            )));
        }
        return Ok(ApprovalOutcome::Approved);
    }

    interactive_prompt_loop(report, req.export_path.as_deref())
}

fn interactive_prompt_loop(
    report: &SecurityReport,
    default_export: Option<&std::path::Path>,
) -> Result<ApprovalOutcome> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut input = String::new();

    loop {
        println!("Options:");
        println!("[1] Approve installation");
        println!("[2] Reject installation");
        println!("[3] View detailed findings");
        println!("[4] Export security report");
        print!("\nSelect option [1-4]: ");
        io::stdout().flush()?;

        input.clear();
        let bytes = reader.read_line(&mut input)?;
        if bytes == 0 {
            return Err(SentinelError::UserRejected);
        }

        match input.trim() {
            "1" => return Ok(ApprovalOutcome::Approved),
            "2" => return Ok(ApprovalOutcome::Rejected),
            "3" => {
                print_detailed_findings(report);
            }
            "4" => {
                let target = default_export.map(PathBuf::from).unwrap_or_else(|| {
                    PathBuf::from(format!("pkg-sentinel-{}.json", report.scan_id))
                });
                report.export_json(&target)?;
                println!("Exported JSON security report to {}\n", target.display());
            }
            _ => {
                println!("Please enter 1, 2, 3, or 4.\n");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        archive::{ArchiveFormat, InspectedArchive},
        config::{Ecosystem, RiskThresholds},
        ecosystems::PackageMetadata,
        risk::assess_risk,
    };
    use std::collections::BTreeMap;

    fn dummy_report(score: u8, confirmed_malicious: bool) -> SecurityReport {
        let thresholds = RiskThresholds::default();
        let meta = PackageMetadata {
            ecosystem: Ecosystem::Npm,
            name: "test-pkg".into(),
            version: "1.0.0".into(),
            description: None,
            tarball_url: "https://example.test/t.tgz".into(),
            archive_format: ArchiveFormat::TarGz,
            expected_sha256: None,
            expected_sha1: None,
            expected_sri: None,
            dependencies: BTreeMap::new(),
            optional_dependencies: BTreeMap::new(),
            scripts: BTreeMap::new(),
            published_at: None,
            maintainers_count: 1,
            is_wheel: false,
        };
        let arch = InspectedArchive {
            format: ArchiveFormat::TarGz,
            sha256: "abc".into(),
            archive_size: 100,
            entry_count: 1,
            total_decompressed_bytes: 100,
            files: vec![],
            binary_files: vec![],
            package_json_raw: None,
            pyproject_toml_raw: None,
            setup_py_raw: None,
            wheel_metadata_raw: None,
        };
        let mut assessment = assess_risk(vec![], &thresholds);
        assessment.score = score;
        assessment.level = thresholds.classify(score);
        assessment.has_confirmed_malicious = confirmed_malicious;
        SecurityReport::build(Some("1.0.0"), &meta, &arch, &[], assessment)
    }

    #[test]
    fn non_interactive_blocks_high_risk_even_with_yes() {
        let rep = dummy_report(65, false);
        let req = ApprovalRequest {
            yes: true,
            dry_run: false,
            allow_risk: None,
            deny_risk: None,
            export_path: None,
        };
        assert!(matches!(
            request_approval(&rep, &PolicyConfig::default(), &req).unwrap_err(),
            SentinelError::PolicyDenied(_)
        ));
    }

    #[test]
    fn confirmed_malicious_is_always_blocked() {
        let rep = dummy_report(95, true);
        let req = ApprovalRequest {
            yes: true,
            dry_run: false,
            allow_risk: Some(RiskLevel::Critical),
            deny_risk: None,
            export_path: None,
        };
        assert!(matches!(
            request_approval(&rep, &PolicyConfig::default(), &req).unwrap_err(),
            SentinelError::PolicyDenied(_)
        ));
    }
}
