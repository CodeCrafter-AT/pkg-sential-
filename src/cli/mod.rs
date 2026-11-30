use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::{
    acquisition::{
        build_http_client, download_verified_artifact, parse_package_spec, AcquiredArtifact,
    },
    approval::{request_approval, ApprovalOutcome, ApprovalRequest},
    archive::inspect_archive_file,
    audit::{
        append_audit_record, read_audit_history, verify_audit_chain, AuditDecision, InstallOutcome,
        NewAuditEntry,
    },
    config::{Ecosystem, RiskLevel, SentinelConfig},
    ecosystems::{collect_transitive_metadata, fetch_package_metadata},
    errors::{Result, SentinelError},
    installer::install_verified_artifact,
    reporting::{print_detailed_findings, print_terminal_summary, SecurityReport},
    risk::assess_risk,
    scanner::{run_all_analyzers, ScanContext},
};

#[derive(Debug, Parser)]
#[command(
    name = "safe-install",
    version,
    about = "pkg-sentinel: Pre-install supply-chain security watchdog for npm and PyPI packages",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    /// Package to inspect, approve, and install (e.g. `lodash` or `lodash@4.17.21`).
    pub package: Option<String>,

    #[command(flatten)]
    pub install_flags: CommonFlags,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Args, Clone, Default)]
pub struct CommonFlags {
    /// Approve low/moderate risk installation non-interactively.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Scan and evaluate approval policy without installing.
    #[arg(long)]
    pub dry_run: bool,

    /// Output JSON instead of human-readable terminal report.
    #[arg(long)]
    pub json: bool,

    /// Show detailed findings immediately in terminal output.
    #[arg(long, short = 'v')]
    pub verbose: bool,

    /// Enforce strict security policy (blocks high/critical risk and unverified transitive trees).
    #[arg(long)]
    pub strict: bool,

    /// Bypass cache (reserved for explicit fresh registry fetches).
    #[arg(long)]
    pub no_cache: bool,

    /// Target package ecosystem (`npm` or `pypi`).
    #[arg(long, short = 'e', default_value = "npm")]
    pub ecosystem: Ecosystem,

    /// Export security report JSON to this path.
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,

    /// Path to a pkg-sentinel TOML configuration file.
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,

    /// Maximum risk level allowed for non-interactive/policy approval.
    #[arg(long)]
    pub allow_risk: Option<RiskLevel>,

    /// Minimum risk level automatically denied by policy.
    #[arg(long)]
    pub deny_risk: Option<RiskLevel>,

    /// Override npm registry base URL.
    #[arg(long)]
    pub npm_registry: Option<String>,

    /// Override PyPI registry base URL.
    #[arg(long)]
    pub pypi_registry: Option<String>,

    /// Allow npm installation when runtime dependencies are present in strict mode.
    #[arg(long)]
    pub allow_unverified_transitive: bool,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan and score a package without installing it.
    Scan {
        package: String,
        #[command(flatten)]
        flags: CommonFlags,
    },
    /// Verify the cryptographic integrity of the security audit log.
    Audit {
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// View or export a previously recorded scan report by scan ID.
    Report {
        scan_id: String,
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show approval, rejection, and installation audit history.
    History {
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Display effective pkg-sentinel configuration and risk thresholds.
    Config {
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Display version information.
    Version,
}

pub async fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Commands::Version) => {
            println!("safe-install (pkg-sentinel) v{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(Commands::Config { config, json }) => {
            let cfg = SentinelConfig::load_or_default(config.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            } else {
                println!("pkg-sentinel Configuration");
                println!("  Data Dir:     {}", cfg.data_dir.display());
                println!("  Audit Log:    {}", cfg.audit_log_path().display());
                println!("  npm Registry: {}", cfg.registries.npm_registry_url);
                println!("  PyPI Reg:     {}", cfg.registries.pypi_registry_url);
                println!(
                    "  Thresholds:   moderate>={}, elevated>={}, high>={}, critical>={}",
                    cfg.thresholds.moderate_min,
                    cfg.thresholds.elevated_min,
                    cfg.thresholds.high_min,
                    cfg.thresholds.critical_min
                );
                println!(
                    "  Policy:       deny>={}, strict={}, ignore_scripts={}",
                    cfg.policy.deny_at_or_above,
                    cfg.policy.strict,
                    !cfg.policy.allow_lifecycle_scripts_after_approval
                );
            }
            Ok(())
        }
        Some(Commands::Report {
            scan_id,
            config,
            output,
            json,
        }) => {
            let cfg = SentinelConfig::load_or_default(config.as_deref())?;
            let report = SecurityReport::load_from_dir(&cfg.reports_dir(), &scan_id)?;
            if let Some(dest) = output {
                report.export_json(&dest)?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                print_terminal_summary(&report);
                print_detailed_findings(&report);
            }
            Ok(())
        }
        Some(Commands::History { config, json }) => {
            let cfg = SentinelConfig::load_or_default(config.as_deref())?;
            let records = read_audit_history(&cfg.audit_log_path())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&records).unwrap_or_default()
                );
            } else if records.is_empty() {
                println!("No audit history recorded yet.");
            } else {
                println!(
                    "{:<5} {:<20} {:<18} {:<10} {:<6} {:<15} {:<13}",
                    "SEQ", "PACKAGE", "VERSION", "RISK", "SCORE", "DECISION", "OUTCOME"
                );
                for r in records {
                    println!(
                        "{:<5} {:<20} {:<18} {:<10} {:<6} {:<15?} {:<13?}",
                        r.payload.seq,
                        r.payload.package_name,
                        r.payload.resolved_version,
                        r.payload.classification,
                        r.payload.risk_score,
                        r.payload.decision,
                        r.payload.install_outcome
                    );
                }
            }
            Ok(())
        }
        Some(Commands::Audit { config, json }) => {
            let cfg = SentinelConfig::load_or_default(config.as_deref())?;
            let log_path = cfg.audit_log_path();
            let count = verify_audit_chain(&log_path)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "audit_log": log_path,
                        "verified_records": count,
                        "chain_valid": true
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Audit log integrity verified: {} record(s) in {} (hash chain valid)",
                    count,
                    log_path.display()
                );
            }
            Ok(())
        }
        Some(Commands::Scan { package, flags }) => {
            execute_scan_only(&package, &flags).await?;
            Ok(())
        }
        None => {
            let Some(pkg) = cli.package else {
                return Err(SentinelError::InvalidPackageSpec(
                    "missing package name (run `safe-install --help` for usage)".into(),
                ));
            };
            execute_install_workflow(&pkg, &cli.install_flags).await
        }
    }
}

pub async fn run_acquisition_and_scan(
    package_input: &str,
    flags: &CommonFlags,
    cfg: &SentinelConfig,
) -> Result<(AcquiredArtifact, SecurityReport)> {
    let spec = parse_package_spec(package_input, flags.ecosystem)?;
    let client = build_http_client(cfg)?;

    let metadata = fetch_package_metadata(&client, &spec, &cfg.registries).await?;
    let artifact = download_verified_artifact(&client, metadata, &cfg.archive_limits).await?;
    let inspected = inspect_archive_file(
        &artifact.artifact_path,
        artifact.format,
        &cfg.archive_limits,
    )?;
    let transitive =
        collect_transitive_metadata(&client, &artifact.metadata, &cfg.registries).await;

    let ctx = ScanContext {
        ecosystem: spec.ecosystem,
        metadata: &artifact.metadata,
        archive: &inspected,
        transitive: &transitive,
    };
    let findings = run_all_analyzers(&ctx);
    let assessment = assess_risk(findings, &cfg.thresholds);

    let report = SecurityReport::build(
        spec.version.as_deref(),
        &artifact.metadata,
        &inspected,
        &transitive,
        assessment,
    );
    report.save_to_dir(&cfg.reports_dir())?;

    Ok((artifact, report))
}

async fn execute_scan_only(package_input: &str, flags: &CommonFlags) -> Result<SecurityReport> {
    let cfg = apply_flag_overrides(
        SentinelConfig::load_or_default(flags.config.as_deref())?,
        flags,
    );
    let (artifact, report) = run_acquisition_and_scan(package_input, flags, &cfg).await?;

    if let Some(out) = &flags.output {
        report.export_json(out)?;
    }
    if flags.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        print_terminal_summary(&report);
        if flags.verbose || !report.findings.is_empty() {
            print_detailed_findings(&report);
        }
    }

    append_audit_record(
        &cfg.audit_log_path(),
        NewAuditEntry {
            scan_id: report.scan_id.clone(),
            ecosystem: report.ecosystem,
            package_name: report.package_name.clone(),
            resolved_version: report.resolved_version.clone(),
            artifact_sha256: artifact.sha256,
            risk_score: report.risk_score,
            classification: report.classification,
            decision: AuditDecision::ScanOnly,
            install_outcome: InstallOutcome::NotAttempted,
            notes: Some("scan-only mode".into()),
        },
    )?;

    Ok(report)
}

async fn execute_install_workflow(package_input: &str, flags: &CommonFlags) -> Result<()> {
    let cfg = apply_flag_overrides(
        SentinelConfig::load_or_default(flags.config.as_deref())?,
        flags,
    );
    let (artifact, report) = run_acquisition_and_scan(package_input, flags, &cfg).await?;

    if let Some(out) = &flags.output {
        report.export_json(out)?;
    }

    if !flags.json {
        print_terminal_summary(&report);
        if flags.verbose {
            print_detailed_findings(&report);
        }
    }

    let approval_req = ApprovalRequest {
        yes: flags.yes,
        dry_run: flags.dry_run,
        allow_risk: flags.allow_risk,
        deny_risk: flags.deny_risk,
        export_path: flags.output.clone(),
    };

    let approval_res = request_approval(&report, &cfg.policy, &approval_req);
    match approval_res {
        Ok(ApprovalOutcome::Approved) => {
            let cwd = std::env::current_dir()?;
            match install_verified_artifact(
                &artifact,
                &cwd,
                &cfg.policy,
                flags.allow_unverified_transitive,
            ) {
                Ok(summary) => {
                    append_audit_record(
                        &cfg.audit_log_path(),
                        NewAuditEntry {
                            scan_id: report.scan_id.clone(),
                            ecosystem: report.ecosystem,
                            package_name: report.package_name.clone(),
                            resolved_version: report.resolved_version.clone(),
                            artifact_sha256: artifact.sha256.clone(),
                            risk_score: report.risk_score,
                            classification: report.classification,
                            decision: AuditDecision::Approved,
                            install_outcome: InstallOutcome::Installed,
                            notes: Some(summary.command_display.clone()),
                        },
                    )?;
                    if flags.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "installed",
                                "report": report,
                                "command": summary.command_display,
                                "scripts_ignored": summary.scripts_ignored
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Installed {}@{} (SHA-256 verified, scripts_ignored={})",
                            report.package_name, report.resolved_version, summary.scripts_ignored
                        );
                    }
                    Ok(())
                }
                Err(err) => {
                    append_audit_record(
                        &cfg.audit_log_path(),
                        NewAuditEntry {
                            scan_id: report.scan_id.clone(),
                            ecosystem: report.ecosystem,
                            package_name: report.package_name.clone(),
                            resolved_version: report.resolved_version.clone(),
                            artifact_sha256: artifact.sha256.clone(),
                            risk_score: report.risk_score,
                            classification: report.classification,
                            decision: AuditDecision::Approved,
                            install_outcome: InstallOutcome::Failed,
                            notes: Some(err.to_string()),
                        },
                    )?;
                    Err(err)
                }
            }
        }
        Ok(ApprovalOutcome::Rejected) => {
            let outcome = if flags.dry_run {
                InstallOutcome::DryRun
            } else {
                InstallOutcome::NotAttempted
            };
            append_audit_record(
                &cfg.audit_log_path(),
                NewAuditEntry {
                    scan_id: report.scan_id.clone(),
                    ecosystem: report.ecosystem,
                    package_name: report.package_name.clone(),
                    resolved_version: report.resolved_version.clone(),
                    artifact_sha256: artifact.sha256.clone(),
                    risk_score: report.risk_score,
                    classification: report.classification,
                    decision: AuditDecision::Rejected,
                    install_outcome: outcome,
                    notes: None,
                },
            )?;
            if flags.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": if flags.dry_run { "dry_run" } else { "rejected" },
                        "report": report
                    }))
                    .unwrap_or_default()
                );
                return Ok(());
            }
            if flags.dry_run {
                println!("Dry-run complete; package was not installed.");
                Ok(())
            } else {
                Err(SentinelError::UserRejected)
            }
        }
        Err(err) => {
            let decision = match err {
                SentinelError::PolicyDenied(_) => AuditDecision::DeniedByPolicy,
                _ => AuditDecision::Rejected,
            };
            append_audit_record(
                &cfg.audit_log_path(),
                NewAuditEntry {
                    scan_id: report.scan_id.clone(),
                    ecosystem: report.ecosystem,
                    package_name: report.package_name.clone(),
                    resolved_version: report.resolved_version.clone(),
                    artifact_sha256: artifact.sha256.clone(),
                    risk_score: report.risk_score,
                    classification: report.classification,
                    decision,
                    install_outcome: InstallOutcome::NotAttempted,
                    notes: Some(err.to_string()),
                },
            )?;
            Err(err)
        }
    }
}

fn apply_flag_overrides(mut cfg: SentinelConfig, flags: &CommonFlags) -> SentinelConfig {
    if flags.strict {
        cfg.policy.strict = true;
    }
    if let Some(npm_url) = &flags.npm_registry {
        cfg.registries.npm_registry_url = npm_url.clone();
    }
    if let Some(pypi_url) = &flags.pypi_registry {
        cfg.registries.pypi_registry_url = pypi_url.clone();
    }
    cfg
}
