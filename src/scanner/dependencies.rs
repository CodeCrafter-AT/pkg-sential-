use crate::scanner::{Finding, FindingCategory, ScanContext, Severity};

/// Minimal versioned local known-malicious intelligence indicator entry.
/// Strictly distinguished from heuristic findings via `confirmed_malicious: true`.
struct KnownMaliciousIoc {
    name: &'static str,
    version_prefix: &'static str,
    advisory_id: &'static str,
    summary: &'static str,
}

const KNOWN_MALICIOUS_INDICATORS: &[KnownMaliciousIoc] = &[
    KnownMaliciousIoc {
        name: "sentinel-test-known-malware",
        version_prefix: "",
        advisory_id: "SENTINEL-IOC-0001",
        summary: "Test intelligence indicator for known malicious supply-chain artifact.",
    },
    KnownMaliciousIoc {
        name: "event-stream",
        version_prefix: "3.3.6",
        advisory_id: "GHSA-mh6f-8j2x-4483",
        summary: "Historical compromised event-stream@3.3.6 release targeting copay wallets.",
    },
    KnownMaliciousIoc {
        name: "ua-parser-js",
        version_prefix: "0.7.29",
        advisory_id: "GHSA-pjwm-rvh2-c87w",
        summary:
            "Historical compromised ua-parser-js@0.7.29 release containing credential stealer.",
    },
];

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Check confirmed intelligence IOCs on root and transitive packages.
    for ioc in KNOWN_MALICIOUS_INDICATORS {
        let name_matches = ctx.metadata.name.eq_ignore_ascii_case(ioc.name);
        let ver_matches =
            ioc.version_prefix.is_empty() || ctx.metadata.version.starts_with(ioc.version_prefix);
        if name_matches && ver_matches {
            findings.push(Finding {
                id: String::new(),
                rule_id: "DEP-CONFIRMED-MALICIOUS-IOC".into(),
                severity: Severity::Critical,
                category: FindingCategory::Dependencies,
                confirmed_malicious: true,
                file_path: "registry-metadata".into(),
                line: None,
                snippet: Some(format!("{}@{}", ctx.metadata.name, ctx.metadata.version)),
                explanation: format!(
                    "CONFIRMED THREAT INTELLIGENCE ({}): {}",
                    ioc.advisory_id, ioc.summary
                ),
                evidence: format!("advisory={}", ioc.advisory_id),
                recommended_action: "Do NOT install this package version.".into(),
                base_points: 95,
            });
        }
    }

    // 2. Inspect direct dependencies for non-registry URLs or unpinned wildcards.
    for (dep, ver) in ctx
        .metadata
        .dependencies
        .iter()
        .chain(ctx.metadata.optional_dependencies.iter())
    {
        let lower_v = ver.to_ascii_lowercase();
        if lower_v.starts_with("http://")
            || lower_v.starts_with("https://")
            || lower_v.starts_with("git+")
            || lower_v.starts_with("git://")
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "DEP-URL-OR-GIT-SPEC".into(),
                severity: Severity::High,
                category: FindingCategory::Dependencies,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{dep}\": \"{ver}\"")),
                explanation: format!(
                    "Dependency '{dep}' points to a mutable remote URL/git specifier '{ver}' outside the registry."
                ),
                evidence: format!("{dep} -> {ver}"),
                recommended_action: "Avoid mutable git/HTTP dependency URLs.".into(),
                base_points: 25,
            });
        } else if ver.trim() == "*" || ver.trim() == "latest" {
            findings.push(Finding {
                id: String::new(),
                rule_id: "DEP-UNPINNED-WILDCARD".into(),
                severity: Severity::Medium,
                category: FindingCategory::Dependencies,
                confirmed_malicious: false,
                file_path: "package.json".into(),
                line: None,
                snippet: Some(format!("\"{dep}\": \"{ver}\"")),
                explanation: format!("Dependency '{dep}' uses unpinned version specifier '{ver}'."),
                evidence: format!("{dep} -> {ver}"),
                recommended_action: "Pin dependency versions to deterministic ranges.".into(),
                base_points: 10,
            });
        }
    }

    // 3. Inspect transitive dependency nodes for lifecycle scripts, IOCs, and unresolved nodes.
    let mut unresolved_count = 0usize;
    for node in ctx.transitive {
        for ioc in KNOWN_MALICIOUS_INDICATORS {
            if node.name.eq_ignore_ascii_case(ioc.name)
                && (ioc.version_prefix.is_empty() || node.version.starts_with(ioc.version_prefix))
            {
                findings.push(Finding {
                    id: String::new(),
                    rule_id: "DEP-TRANSITIVE-MALICIOUS-IOC".into(),
                    severity: Severity::Critical,
                    category: FindingCategory::Dependencies,
                    confirmed_malicious: true,
                    file_path: format!("transitive:{}:{}", node.name, node.version),
                    line: None,
                    snippet: Some(format!("{}@{}", node.name, node.version)),
                    explanation: format!(
                        "CONFIRMED THREAT INTELLIGENCE in transitive dependency ({}): {}",
                        ioc.advisory_id, ioc.summary
                    ),
                    evidence: format!("depth={}, advisory={}", node.depth, ioc.advisory_id),
                    recommended_action:
                        "Reject installation due to compromised transitive dependency.".into(),
                    base_points: 90,
                });
            }
        }

        if !node.resolved {
            unresolved_count += 1;
        }

        for hook in ["preinstall", "install", "postinstall"] {
            if let Some(cmd) = node.scripts.get(hook) {
                findings.push(Finding {
                    id: String::new(),
                    rule_id: "DEP-TRANSITIVE-LIFECYCLE".into(),
                    severity: Severity::High,
                    category: FindingCategory::Dependencies,
                    confirmed_malicious: false,
                    file_path: format!("transitive:{}@{}", node.name, node.version),
                    line: None,
                    snippet: Some(format!("\"{hook}\": \"{cmd}\"")),
                    explanation: format!(
                        "Transitive dependency '{}@{}' (depth {}) defines a '{}' lifecycle hook.",
                        node.name, node.version, node.depth, hook
                    ),
                    evidence: cmd.clone(),
                    recommended_action: "Keep --ignore-scripts enabled during installation.".into(),
                    base_points: 22,
                });
            }
        }
    }

    if unresolved_count > 0 {
        findings.push(Finding {
            id: String::new(),
            rule_id: "DEP-UNRESOLVED-TRANSITIVE".into(),
            severity: Severity::Medium,
            category: FindingCategory::Dependencies,
            confirmed_malicious: false,
            file_path: "dependencies".into(),
            line: None,
            snippet: None,
            explanation: format!(
                "{unresolved_count} transitive dependency node(s) could not be resolved from registry metadata."
            ),
            evidence: format!("unresolved_count={unresolved_count}"),
            recommended_action: "Verify transitive packages under --strict policy before installing.".into(),
            base_points: 12,
        });
    }

    // 4. Unusual dependency count check
    if ctx.metadata.dependencies.len() > 25 || ctx.transitive.len() > 35 {
        findings.push(Finding {
            id: String::new(),
            rule_id: "DEP-HIGH-FANOUT".into(),
            severity: Severity::Medium,
            category: FindingCategory::Dependencies,
            confirmed_malicious: false,
            file_path: "dependencies".into(),
            line: None,
            snippet: None,
            explanation: format!(
                "Package has high dependency fan-out ({} direct, {} transitive inspected).",
                ctx.metadata.dependencies.len(),
                ctx.transitive.len()
            ),
            evidence: format!(
                "direct={}, transitive={}",
                ctx.metadata.dependencies.len(),
                ctx.transitive.len()
            ),
            recommended_action: "Review large dependency tree surface area.".into(),
            base_points: 12,
        });
    }

    // 5. Unexpected compiled native binaries inside archive
    if !ctx.archive.binary_files.is_empty() {
        findings.push(Finding {
            id: String::new(),
            rule_id: "DEP-NATIVE-BINARY-INCLUDED".into(),
            severity: Severity::Medium,
            category: FindingCategory::Dependencies,
            confirmed_malicious: false,
            file_path: ctx.archive.binary_files[0].clone(),
            line: None,
            snippet: Some(ctx.archive.binary_files.join(", ")),
            explanation: format!(
                "Archive ships {} precompiled native binary file(s) which cannot be statically source-audited.",
                ctx.archive.binary_files.len()
            ),
            evidence: ctx.archive.binary_files.join(", "),
            recommended_action: "Verify native binaries come from a trusted maintainer.".into(),
            base_points: 15,
        });
    }

    findings
}
