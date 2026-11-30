use regex::Regex;

use crate::scanner::{
    first_line_matches, is_code_file, Finding, FindingCategory, ScanContext, Severity,
};

pub fn analyze(ctx: &ScanContext<'_>) -> Vec<Finding> {
    let ssh_re = Regex::new(
        r"(?i)(~/\.ssh|['\x22/]\.ssh(/|['\x22])|id_rsa|id_ed25519|id_ecdsa|authorized_keys)",
    )
    .expect("static regex");
    let cloud_cred_re = Regex::new(
        r"(?i)(\.aws/credentials|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GOOGLE_APPLICATION_CREDENTIALS|\.kube/config|\.git-credentials|\.npmrc|\.pypirc|\.docker/config\.json)",
    )
    .expect("static regex");
    let browser_cred_re = Regex::new(
        r"(?i)(Login Data|Cookies\.sqlite|logins\.json|AppData/Local/Google/Chrome|Library/Keychains)",
    )
    .expect("static regex");
    let dotenv_re =
        Regex::new(r"(?i)(readFileSync|readFile|open)\s*\([^)]*['\x22][^'\x22]*\.env['\x22]")
            .expect("static regex");
    let env_harvest_re = Regex::new(
        r"(JSON\.stringify\(\s*process\.env\s*\)|Object\.(keys|entries|values)\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|env\s*\|\s*curl)",
    )
    .expect("static regex");
    let sensitive_env_key_re = Regex::new(
        r"process\.env\.(GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET|SECRET_KEY)",
    )
    .expect("static regex");

    let mut findings = Vec::new();

    for file in &ctx.archive.files {
        if !is_code_file(&file.path) {
            continue;
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &ssh_re, 1).first() {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-SSH-KEY-ACCESS".into(),
                severity: Severity::Critical,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code references SSH private keys or ~/.ssh directory paths.".into(),
                evidence: snippet.clone(),
                recommended_action:
                    "Reject unless this is explicitly an SSH key management utility.".into(),
                base_points: 40,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &cloud_cred_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-CLOUD-OR-GIT-CREDS".into(),
                severity: Severity::Critical,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code references cloud, Git, Kubernetes, or package-registry credential files/tokens.".into(),
                evidence: snippet.clone(),
                recommended_action: "Inspect credential access carefully before installation.".into(),
                base_points: 40,
            });
        }

        if let Some((line, snippet)) =
            first_line_matches(&file.content, &browser_cred_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-BROWSER-KEYCHAIN".into(),
                severity: Severity::Critical,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code references browser credential databases or OS keychain paths."
                    .into(),
                evidence: snippet.clone(),
                recommended_action:
                    "Reject immediately unless verified as a security auditing tool.".into(),
                base_points: 40,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &dotenv_re, 1).first() {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-DOTENV-READ".into(),
                severity: Severity::High,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code directly opens/reads a .env secrets file.".into(),
                evidence: snippet.clone(),
                recommended_action: "Verify if reading .env is expected behavior for this package."
                    .into(),
                base_points: 22,
            });
        }

        if let Some((line, snippet)) = first_line_matches(&file.content, &env_harvest_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-ENV-HARVEST".into(),
                severity: Severity::High,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation: "Code serializes or enumerates the entire process environment (process.env / os.environ).".into(),
                evidence: snippet.clone(),
                recommended_action: "Audit why the package collects all environment variables.".into(),
                base_points: 25,
            });
        } else if let Some((line, snippet)) =
            first_line_matches(&file.content, &sensitive_env_key_re, 1).first()
        {
            findings.push(Finding {
                id: String::new(),
                rule_id: "SEC-SENSITIVE-ENV-VAR".into(),
                severity: Severity::High,
                category: FindingCategory::Secrets,
                confirmed_malicious: false,
                file_path: file.path.clone(),
                line: Some(*line),
                snippet: Some(snippet.clone()),
                explanation:
                    "Code explicitly accesses high-value secret environment variable names.".into(),
                evidence: snippet.clone(),
                recommended_action: "Check whether token access aligns with the package's API."
                    .into(),
                base_points: 20,
            });
        }
    }

    findings
}
